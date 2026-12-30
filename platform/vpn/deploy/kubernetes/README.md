# On-premises Kubernetes HA deployment

This package is an acceptance-gated deployment foundation for Secure
Transmission. It is not a claim that the complete VPN product is production
ready. It packages the control services and provides an explicitly
experimental Kubernetes data-plane mode; the preferred production gateway
firewall is node-resident and systemd-managed.

The package is pinned to Kubernetes `v1.36.3`, kubeadm
`kubeadm.k8s.io/v1beta4`, and Helm `v4.2.3`. See
[`VERSION-PINS.md`](VERSION-PINS.md).

## Delivered and not delivered

Delivered here:

- a real three-control-plane, stacked-etcd kubeadm template behind an external
  API load balancer;
- placement for three or more dedicated control-workload workers and four or
  more dedicated gateway/firewall workers across three failure domains;
- an immutable-digest Helm chart with three API replicas, two web replicas,
  PDBs, hard host anti-affinity, zone spread, probes, resource bounds, graceful
  rolling updates, restricted control pods, and default-deny policies;
- pre-install/pre-upgrade database migration hooks that use only an existing
  Secret;
- a separately isolated privileged data-plane namespace and feature-gated,
  acceptance-only host-network DaemonSets;
- a node-resident firewall unit whose ordering precedes kubelet and the gateway;
- an offline lock format, checksum verifier, containerd importer, and local-only
  Helm installer;
- validation and production-promotion gates.

The site must provide and operate these prerequisites. The chart fails to
render until they are acknowledged:

- a redundant external TCP load balancer for the Kubernetes API;
- a commissioned CNI whose NetworkPolicy behavior has been tested;
- an HA PostgreSQL endpoint whose server certificate contains the exact
  `database.sslServerName` DNS/IP SAN, the issuing CA in the API Secret,
  backups, restore drills, and capacity for at least the configured API
  connection pools; the chart fixes `database.sslMode` to `verify-full` and
  supplies the same pinned identity to API, migration, and integration-worker
  database clients;
- HA enterprise CA/RA services and revocation publication;
- HA IdP/MFA services;
- HA DNS and time synchronization;
- an offline registry or correctly preloaded containerd image stores;
- host-input filtering, routed protected application networks, and physical or
  upstream firewall rules that eliminate every non-tunnel route to application
  VIPs.

This repository does **not** deploy the load balancer, CNI, PostgreSQL, CA,
IdP, DNS/NTP infrastructure, application backends, or physical no-bypass ACLs.
Do not report those systems as HA merely because the chart has multiple pods.

For a deliberately limited demonstration on exactly two physical Proxmox
hosts, `deploymentStage: acceptance` may be paired with
`acceptance.twoHostFunctionalDemo: true` and
`scheduling.minimumFailureDomains: 2`. That lane still requires a working
external API/load-balancer path, validated NetworkPolicy enforcement, offline
images, and verified no-bypass routing. It permits the four dependency *HA*
acknowledgements (PostgreSQL, CA, IdP/MFA, and DNS/NTP) to remain honestly
false while their single-site functional instances are tested. The chart
rejects this switch in production. It demonstrates restart/recovery behavior,
not survival of either physical host or production HA.

That two-host lane can also provide a from-scratch, disposable identity path
by enabling `acceptance.demoBootstrap.enabled`, its nested device CA, and
`allowUnattestedDemoIssuance` together. This is accepted only with
`deploymentStage: acceptance`, `acceptance.twoHostFunctionalDemo: true`, and
`api.runtimeEnvironment: development`. It mounts a site-created demo CA and
bootstrap HMAC key from the existing API Secret, enables the built-in demo
OIDC provider, and permits explicitly unattested first certificate issuance.
It also requires `acceptance.demoBootstrap.clientRelease.existingClaim` to name
a pre-created PVC containing the manifest-verified generic Windows release.
Every partial combination and every production use fails Helm rendering. It is
functional-demo enrollment, not commissioned enterprise CA/RA or IdP/MFA.
Prove both the positive lane and its negative guards with the cached Helm image
without network access:

```powershell
.\deploy\kubernetes\validation\validate-acceptance-demo-render.ps1 -UseDockerHelm
```

## Required topology

Use at least ten independently rebootable machines or VMs:

| Role | Minimum | Placement |
| --- | ---: | --- |
| Kubernetes control plane + stacked etcd | 3 | one in each of `zone-a`, `zone-b`, `zone-c` |
| Secure Transmission control-workload worker | 3 | one in each zone |
| Dedicated gateway + firewall worker | 4 | spread across all three zones |

Do not put all nodes on one physical host, one storage controller, one top-of-
rack switch, or one power domain and call that HA. Control-plane nodes retain
their `NoSchedule` taint and do not run the application workloads. Gateway
workers receive a separate taint and may not run ordinary workloads.

The capacity baseline is four gateway nodes at 100 concurrent acceptance
sessions per node. After loss of one node, three nodes retain 300-session
capacity. These numbers are an acceptance workload, not a throughput proof.
The final kernel, strongSwan/IPsec build, IKE/ESP proposal and rekey profile, CPU/NIC, firewall
tuple count, application traffic, and failure scenario must be benchmarked.

Before using these templates for a site build, run the local static bootstrap
guard from the repository root:

```powershell
node .\scripts\assurance\run-kubeadm-ha-bootstrap-guard.mjs
```

The guard writes
`deploy/kubernetes/test-evidence/kubeadm-ha-bootstrap-guard-<UTC timestamp>.json`
and checks the kubeadm templates, example node layout, and live-cluster
validator for the external API load balancer, stacked local etcd, hardened
API/kubelet settings, separated control-plane and worker joins, 3/3/4 node
layout across three zones, and required taints. It is static packaging
evidence only; still run checksum-verified kubeadm native validation and live
cluster failover/CNI/load-balancer acceptance.

Before setting any production prerequisite flag in `site-values.yaml`, complete
the on-prem site workbook and run the site-workbook guard:

```powershell
Copy-Item .\deploy\site-config.example.yaml .\deploy\site-config.site.yaml

node .\scripts\assurance\run-onprem-site-workbook-guard.mjs `
  --workbook .\deploy\site-config.site.yaml `
  --require-no-sentinels
```

The guard writes
`deploy/test-evidence/onprem-site-workbook-guard-<UTC timestamp>.json` and
rejects local-compose/single-host topology, non-HA PostgreSQL, local demo IdP,
fewer than four paired VPN gateway/firewall instances, fewer than three
failure domains, insufficient N+1 300-session surviving capacity, and retained
secret-bundle/PFX/private-key names. It is static local evidence only; the
commissioned workbook, live cluster, packet-path, strongSwan/IPsec XFRM, failover, and signed
owner evidence remain mandatory.

Then copy and complete the on-prem dependency commissioning contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\onprem-dependencies-commissioning.example.json `
  .\deploy\kubernetes\commissioning\onprem-dependencies-commissioning.site.json

node .\scripts\assurance\run-onprem-dependencies-commissioning-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\onprem-dependencies-commissioning.site.json `
  --require-no-sentinels
```

The guard writes
`deploy/kubernetes/test-evidence/onprem-dependencies-commissioning-guard-<UTC timestamp>.json`
and checks the site prerequisite evidence for API load-balancer readiness, CNI
NetworkPolicy enforcement, HA PostgreSQL, CA/revocation, IdP/MFA, DNS/NTP,
offline registry, monitoring/audit, and protected-network no-bypass behavior.
It is static packaging evidence only; keep the signed site failover, restore,
packet, and physical no-bypass records with the release evidence.

Before treating the on-prem platform dependencies as production-ready, copy
and complete the external HA services acceptance contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\external-ha-services-acceptance.example.json `
  .\deploy\kubernetes\commissioning\external-ha-services-acceptance.site.json

node .\scripts\assurance\run-external-ha-services-acceptance-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\external-ha-services-acceptance.site.json `
  --require-no-sentinels
```

The guard writes
`deploy/kubernetes/test-evidence/external-ha-services-acceptance-guard-<UTC timestamp>.json`
and checks that the site must retain signed behavioral acceptance for
PostgreSQL, IdP/MFA, CA/CRL/OCSP/HSM, DNS/NTP, Kubernetes API/etcd/CNI,
portal/broker and per-gateway load balancers, offline registry,
monitoring/SIEM/WORM, support-bundle handling, backup/restore/rollback/
break-glass drills, physical no-bypass ACLs, dependency fail-closed negative
matrix, reconnect storm under dependency failover, and owner acceptance. It is
static local evidence only; the commissioned on-prem service failover, restore,
packet, routing, and signed owner reports remain mandatory.

Before making any production cryptographic, QRNG, or key-rotation claim, copy
and complete the entropy/key-rotation acceptance contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\entropy-key-rotation-acceptance.example.json `
  .\deploy\kubernetes\commissioning\entropy-key-rotation-acceptance.site.json

node .\scripts\assurance\run-entropy-key-rotation-acceptance-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\entropy-key-rotation-acceptance.site.json `
  --require-no-sentinels
```

The guard writes
`deploy/kubernetes/test-evidence/entropy-key-rotation-acceptance-guard-<UTC timestamp>.json`
and checks the approved claim boundary: hybrid post-quantum-resistant key
establishment, not production quantum-encrypted marketing. It also locks TLS
1.3, `X25519MLKEM768`, `AES-256-GCM`, classical-only downgrade rejection,
target strongSwan/IPsec XFRM packet-path evidence or a signed exception, QRNG as only a
health-tested optional entropy source mixed into an approved DRBG, no dummy or
directly reused QRNG seed in production, timer/volume rekey, simultaneous
rekey load, gateway/firewall ACK-key rotations, CRL rotation, certificate
renewal, gateway-token rotation and emergency revocation, rollback high-water
marks, and signed acceptance evidence.

Before promoting identity, MFA, or device-certificate lifecycle behavior,
copy and complete the production identity/PKI acceptance contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\production-identity-pki-acceptance.example.json `
  .\deploy\kubernetes\commissioning\production-identity-pki-acceptance.site.json

node .\scripts\assurance\run-production-identity-pki-acceptance-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\production-identity-pki-acceptance.site.json `
  --require-no-sentinels
```

The guard writes
`deploy/kubernetes/test-evidence/production-identity-pki-acceptance-guard-<UTC timestamp>.json`
and checks that the source, API contract, and runbooks keep the production
boundary explicit: authoritative HA IdP/MFA, HTTPS-pinned OIDC/JWKS with
separate audiences, admin reauthentication/session invalidation, no-PFX
CSR-only device certificate lifecycle, RA-signed TPM attestation, client-auth
certificate profile, mTLS renewal/revocation proof, CA/CRL/OCSP/HSM
monitoring, broker revocation rejection, and admin-controlled user/device/app
access. It is static packaging evidence only; retain the signed IdP, CA,
attestation, CRL/OCSP, broker, help-desk, and SIEM/WORM acceptance reports.

Before exposing the broker SNI to managed VPN clients or gateway agents, copy
and complete the broker edge mTLS/CRL acceptance contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\broker-edge-mtls-crl-acceptance.example.json `
  .\deploy\kubernetes\commissioning\broker-edge-mtls-crl-acceptance.site.json

node .\scripts\assurance\run-broker-edge-mtls-crl-acceptance-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\broker-edge-mtls-crl-acceptance.site.json `
  --require-no-sentinels
```

The guard writes
`deploy/kubernetes/test-evidence/broker-edge-mtls-crl-acceptance-guard-<UTC timestamp>.json`
and checks the dedicated broker SNI, L4 TLS pass-through, no load-balancer TLS
termination, source-IP preservation, no-SNI/wrong-SNI rejection, NGINX client
CA and CRL validation, broker-only mTLS, disabled mTLS session cache/tickets,
API recomputation of the forwarded leaf certificate, exact trusted proxy
CIDRs, hostile forwarded-header rejection, CRL digest rollout with
`maxUnavailable: 0`, and current/no/expired/revoked certificate outcomes. Live
production evidence must prove the revoked serial rejected on every web replica
during CRL rollover, with CRL freshness/expiry monitoring and fail-closed CRL
fetch behavior.

Before exposing the administrator portal, copy and complete the admin
control-plane acceptance contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\admin-control-plane-acceptance.example.json `
  .\deploy\kubernetes\commissioning\admin-control-plane-acceptance.site.json

node .\scripts\assurance\run-admin-control-plane-acceptance-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\admin-control-plane-acceptance.site.json `
  --require-no-sentinels
```

Set `commissionedAdministratorSources.adminPortalAllowedCidrs` in the contract
to the exact commissioned administrator jump-host or management-VLAN CIDRs, and
make `public.adminPortalAllowedCidrs` use the same admin portal source allow-list.
The guard rejects
internet-wide, duplicate, non-canonical, or too-broad administrator source
CIDRs and requires exact admin jump-host and administrator-device IDs.
Set `OIDC_SESSION_REQUIRE_ADMIN_DEVICE=true` for production administrator
sessions and make `OIDC_SESSION_ADMIN_DEVICE_IDS` match those commissioned
administrator-device IDs; admin sessions without that allow-listed OIDC claim
fail closed before admin actions can run.
It also rejects retained admin evidence artifact names that imply
PFX/PKCS#12/private-key/client-bundle/password-bundle/secret-bundle/raw-key,
seed, or exported-key material.
Production preflight also rejects an internet-wide admin portal source
allow-list. The NGINX container renders those CIDRs into `allow` directives
followed by `deny all` on the administrator browser virtual server, while the
broker stays on its dedicated mTLS SNI. This is static packaging evidence only;
retain live load-balancer source-IP preservation, normal-client negative tests,
admin jump host positive tests, admin device posture, SIEM/WORM audit export,
and signed customer acceptance evidence.

Before promoting any node-resident Linux gateway/firewall host, copy and
complete the target-host commissioning contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\linux-dataplane-target-commissioning.example.json `
  .\deploy\kubernetes\commissioning\linux-dataplane-target-commissioning.site.json

node .\scripts\assurance\run-linux-dataplane-commissioning-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\linux-dataplane-target-commissioning.site.json `
  --require-no-sentinels
```

The guard writes
`deploy/kubernetes/test-evidence/linux-dataplane-commissioning-guard-<UTC timestamp>.json`
and checks the contract, systemd units, Kubernetes runbook, firewall operations
guide, and end-to-end guide for node-resident fail-closed ordering, default
drop before VPN accept, nftables/conntrack behavior, strongSwan/IPsec XFRM packet-path
evidence, per-gateway endpoint withdrawal, N+1 HA/no-bypass evidence, unique
ACK-key material, package permissions, rollback, and monitoring requirements.
It is static evidence only; retain live target-host evidence for every
commissioned gateway/firewall node.

Before claiming VPN gateway/firewall capacity or HA, copy and complete the
traffic acceptance contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\vpn-ha-traffic-acceptance.example.json `
  .\deploy\kubernetes\commissioning\vpn-ha-traffic-acceptance.site.json

node .\scripts\assurance\run-vpn-ha-traffic-acceptance-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\vpn-ha-traffic-acceptance.site.json `
  --require-no-sentinels
```

The guard writes
`deploy/kubernetes/test-evidence/vpn-ha-traffic-acceptance-guard-<UTC timestamp>.json`
and checks that the site record retains the production-equivalent 300-session
traffic evidence, one-gateway-loss N+1 proof, configured per-gateway
session-limit capacity math, reconnect storm, timer rekey, policy removal,
revocation, throughput, latency, packet-loss, resource headroom, direct
no-bypass, monitoring/audit, and soak evidence. It is static
evidence only; the live multi-host packet-path run and signed acceptance record
remain mandatory.

## 1. Build the offline bundle in a connected staging environment

Never let a production node improvise versions or download during install.

1. Copy `offline/artifacts.lock.example.tsv` to
   `BUNDLE/artifacts.lock.tsv`.
2. Render `kubeadm/kubeadm-init.yaml.tmpl` for the site and run:

   ```bash
   kubeadm config validate --config kubeadm-init.yaml
   kubeadm config images list --config kubeadm-init.yaml
   ```

   Export every returned image with the exact repository/tag expected by
   kubeadm. Record the OCI archive SHA-256 and resolved image digest in the
   lock. Include the approved CNI images and manifest.

3. Build the four project images through the reviewed release pipeline. Scan,
   sign, and produce SBOM/provenance evidence. Export OCI archives that retain
   the exact digest references used by `site-values.yaml`.
   If `supportAssistant.enabled: true`, also build, scan and export its image
   and add an `image` lock row named `secure-transmission-support-assistant`.
   Its runtime reference must exactly match `images.supportAssistant` and its
   canonical SHA-256 digest. The installer requires this binding when enabled.
4. Package this chart with the verified Helm binary:

   ```bash
   helm package charts/secure-transmission \
     --destination BUNDLE/charts
   ```

5. Add the pinned Helm and kubeconform binaries, a pinned Kubernetes JSON-schema
   archive, the Kubernetes/containerd OS packages, chart, and images to the
   paths named by the lock.
6. Replace every sentinel in the lock, then verify:

   ```bash
   cp offline/verify-bundle.sh BUNDLE/
   BUNDLE/verify-bundle.sh BUNDLE BUNDLE/artifacts.lock.tsv
   ```

Move the bundle through the site's approved one-way or removable-media
procedure. Re-run the checksum verifier after every copy. The verifier checks
integrity; the release process must separately verify signatures, provenance,
SBOMs, and vulnerability policy before approval.

Before approving that bundle for production install, copy and complete the
offline supply-chain acceptance contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\offline-supply-chain-acceptance.example.json `
  .\deploy\kubernetes\commissioning\offline-supply-chain-acceptance.site.json
node .\scripts\assurance\run-offline-supply-chain-acceptance-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\offline-supply-chain-acceptance.site.json `
  --require-no-sentinels
```

The guard is static packaging evidence. It proves the source/runbooks still
require locked artifact hashes, immutable workload image digests, local-only
image import and Helm install, signed checksum/image/chart evidence, SBOM and
provenance records, vulnerability policy disposition, approved Node.js runtime
baseline, and retained per-node import/install logs. It does not replace the
actual signed bundle, signature-verification logs, SBOM/provenance review,
host-package verification, media chain-of-custody, or node install evidence.

Mark the supplied shell entrypoints executable in the reviewed bundle:

```bash
chmod 0755 bootstrap/*.sh validation/*.sh offline/*.sh
```

## 2. Prepare every node

Use a site-hardened, supported Linux distribution and a pinned kernel. Install
containerd, kubelet, kubeadm, and kubectl `v1.36.3` from the approved offline
package repository. Configure:

- UEFI Secure Boot and TPM-backed host identity where required by site policy;
- synchronized on-premises NTP;
- swap disabled unless a separately reviewed kubelet swap design is used;
- the systemd cgroup driver in containerd;
- required kernel forwarding, nftables, conntrack, XFRM/IPsec state and policy support, nftables, conntrack, and strongSwan kernel-plugin dependencies
  on gateway workers;
- host-input rules for only the documented Kubernetes, management, tunnel,
  monitoring, DNS/NTP, PKI, and IdP flows;
- durable local storage for `/var/lib/etcd` and
  `/var/lib/secure-transmission/firewall`;
- tested etcd backup and restore procedures.

On every node, import locked images before starting kubeadm:

```bash
sudo offline/import-images.sh BUNDLE BUNDLE/artifacts.lock.tsv
sudo ctr -n k8s.io images list
```

`imagePullPolicy: Never` is intentional. A missing image must stop the install,
not trigger an internet lookup.

Before initializing each control plane, install the audit policy:

```bash
sudo install -D -o root -g root -m 0644 \
  kubeadm/audit-policy.yaml /etc/kubernetes/audit-policy.yaml
sudo install -d -o root -g root -m 0700 /var/log/kubernetes/audit
```

## 3. Commission the Kubernetes API load balancer

Create a redundant TCP load-balancer VIP/FQDN on port `6443` and configure all
three control-plane IPs as backends on port `6443`. Before kubeadm, test from
every node:

```bash
nc -zv -w 2 API_LB_FQDN 6443
```

`connection refused` is expected before the first API server exists; a timeout
means routing or the load balancer is wrong. After bootstrap, use an
authenticated `/readyz` check or the site's reviewed TCP health policy. The
load balancer must stop routing to an unhealthy control plane.

## 4. Bootstrap the three-control-plane cluster

Copy the templates; replace every `CHANGE_ME` value without committing tokens,
certificate keys, or site addresses:

```bash
cp kubeadm/kubeadm-init.yaml.tmpl kubeadm-init.yaml
cp kubeadm/join-control-plane.yaml.tmpl join-control-plane-2.yaml
cp kubeadm/join-control-plane.yaml.tmpl join-control-plane-3.yaml
cp kubeadm/join-worker.yaml.tmpl join-worker.yaml
grep -R -n CHANGE_ME kubeadm-*.yaml join-*.yaml
validation/validate-kubeadm-configs.sh \
  kubeadm-init.yaml \
  join-control-plane-2.yaml \
  join-control-plane-3.yaml \
  join-worker.yaml
```

On control plane 1:

```bash
sudo kubeadm init --config kubeadm-init.yaml --upload-certs
```

Protect the output. The uploaded-certificate decryption key expires after two
hours by default. Put the short-lived values into each control-plane join file,
validate it, and join control planes 2 and 3 **one at a time**:

```bash
sudo kubeadm config validate --config join-control-plane-2.yaml
sudo kubeadm join --config join-control-plane-2.yaml
```

Install the already mirrored, approved CNI from its locked local manifest.
NetworkPolicy enforcement must be behaviorally tested; the presence of the
NetworkPolicy API alone is not evidence of enforcement.

Create a fresh short-lived worker token and CA pin, render one worker join file
per worker, validate, and join all six or more workers. From the administrative
host, confirm all nodes are Ready.

## 5. Label, taint, and validate the failure-domain layout

Copy `bootstrap/node-layout.example.sh`, replace the ten node names, inspect it,
and run it. It issues explicit label and taint commands for:

- three control planes across three zones;
- three control-workload workers across three zones;
- four gateway/firewall workers across three zones.

Then create the isolated namespaces and the baseline policies **before** Helm
hooks run:

```bash
kubectl apply -f bootstrap/namespaces-and-default-deny.yaml
validation/validate-cluster.sh
```

If namespace names are customized in values, create equivalently labelled
namespaces and default-deny policies and adapt the cluster validation script.

Before installing or packaging a site values file, run the render-only HA
topology gate with the checksum-verified Helm binary:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\validation\validate-ha-render.ps1 `
  -HelmBin C:\path\to\helm.exe `
  -ChartPath .\charts\secure-transmission `
  -ValuesPath .\validation\ci-values.yaml
```

If the approved `alpine/helm:4.2.3` image is already loaded in Docker, use
the networkless containerized mode instead:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\validation\validate-ha-render.ps1 -UseDockerHelm
```

This local gate does not contact a cluster. It proves the rendered package has
three API replicas, two web replicas, PDBs, hard anti-affinity, zone spread,
four commissioned gateway IDs/endpoints, paired firewall and gateway
DaemonSets, the gateway's default-drop firewall readiness dependency, and a
per-node `externalTrafficPolicy: Local` NodePort advertisement. It also
cross-checks the rendered API and gateway DaemonSet session ceilings plus the
per-gateway in-flight CONNECT authorization cap so admission cannot be rendered
above commissioned runtime capacity. It does not
replace `validate-cluster.sh`, server-side dry-run, CNI behavior, strongSwan/IPsec XFRM,
physical no-bypass, or failure-domain tests.

## 6. Install the preferred node-resident firewall gate

Kubernetes cannot continuously prove cross-DaemonSet ordering through node
reboots, force deletion, kubelet outage, CNI restart, or stale hostPath marker.
Production therefore uses the host firewall before kubelet, before
strongSwan/charon, and before the gateway agent:

```bash
sudo install -D -o root -g root -m 0644 \
  systemd/secure-transmission-firewall.service \
  /etc/systemd/system/secure-transmission-firewall.service
sudo install -D -o root -g root -m 0644 \
  systemd/strongswan.service.d/10-firewall-ordering.conf \
  /etc/systemd/system/strongswan.service.d/10-firewall-ordering.conf
sudo install -D -o root -g root -m 0644 \
  systemd/secure-transmission-gateway-agent.service.d/10-firewall-ordering.conf \
  /etc/systemd/system/secure-transmission-gateway-agent.service.d/10-firewall-ordering.conf
sudo systemctl daemon-reload
sudo systemctl enable secure-transmission-firewall.service
sudo systemctl start secure-transmission-firewall.service
sudo systemctl status secure-transmission-firewall.service
sudo nft list table inet st_gateway
```

Do this on all four gateway workers. Commission each node with a unique
gateway ID, durable high-water directory, signed-policy keyring, tunnel
interface, protected interface, and gateway-local firewall acknowledgement
Ed25519 key. Create `st-firewall-ack`, put only the gateway-agent account in
that group, keep the private key root-only at
`/etc/secure-transmission/secrets/firewall-ack-private-key.pem`, and provision
only its public key in the agent's root-managed acknowledgement keyring. The
initial empty-state result must be a
default-drop table. On restart the reconciler may restore only its durable,
signed, unexpired exact-tuple policy; expired or unsafe state must fail closed.

The firewall unit first runs `enforce` synchronously. Only after that command
has committed and checked the default-drop baseline can systemd start
`strongswan.service`. The long-running watch consumes
`/run/secure-transmission-gateway-agent/gateway-policy.json`. The agent owns
that RuntimeDirectory and atomically publishes signed full snapshots there.
The firewall does not wait for the agent (which would create a dependency
cycle); a missing inbox retains and reasserts the already enforced baseline.
Firewall failure is coupled through `BindsTo` to both strongSwan and the gateway
agent. After each kernel reassertion the firewall atomically publishes
`/run/secure-transmission/firewall-apply-ack.json`, signed over the exact
gateway, generation, signed policy epoch, policy-payload digest, expiry, apply
time, and status. The agent accepts new sessions only with a fresh exact
`applied` proof and a current authenticated control-plane runtime lease.

The separately supplied gateway unit must:

- `Requires=` and start `After=` the firewall unit;
- start `After=strongswan.service`; the strongSwan drop-in starts after the
  firewall and `Before=secure-transmission-gateway-agent.service`, avoiding a
  dependency cycle while retaining `BindsTo` fail-together behavior;
- refuse to listen or advertise until the firewall health check succeeds;
- withdraw its external load-balancer/BGP endpoint immediately if firewall
  health is lost;
- never add a direct route from client networks to protected application VIPs.

Set `dataPlane.kubernetesManaged=false` and
`dataPlane.nodeResidentSystemdFirewallInstalled=true` in site values.

### Acceptance-only DaemonSet mode

The chart contains feature-gated firewall and gateway DaemonSets for integration
testing. To render them, set all three:

```yaml
dataPlane:
  kubernetesManaged: true
  allowExperimentalKubernetesManagedDataPlane: true
  firewall:
    enabled: true
  gateway:
    enabled: true
```

The firewall Secret must contain one `<node-name>.json` configuration per
gateway node. Each config uses `/firewall-state` as its state directory and
addresses a snapshot at
`/run/secure-transmission/<node-name>.policy.json`. The gateway Secret contains
one `<node-name>.conf` per node. Its image must honor:

```text
--config FILE
--firewall-readiness-file FILE
--readiness-file FILE
```

The firewall gets only `CAP_NET_ADMIN`. The gateway gets `CAP_NET_ADMIN` and
`CAP_NET_RAW`; neither is `privileged`, neither gets a service-account token,
and both are pinned to tainted gateway nodes. Their host networking and host
nftables access still give them substantial node authority. NetworkPolicy
cannot be assumed to isolate host-network traffic.

The firewall synchronously enforces its durable default-drop baseline before
writing a five-second readiness lease. The gateway waits for and continuously
checks that lease. Only Ready gateway endpoints enter the NodePort Service.
This reduces risk but does not remove the Kubernetes ordering races described
above, so the chart rejects this mode when `deploymentStage=production`.
Before using this mode in an integration lab, run the static acceptance guard
from the repository root:

```powershell
node .\scripts\assurance\run-kubernetes-dataplane-acceptance-guard.mjs
```

The guard writes
`deploy/kubernetes/test-evidence/kubernetes-dataplane-acceptance-guard-<UTC timestamp>.json`
and checks that the paired firewall/gateway DaemonSet templates keep
firewall-before-gateway default-drop readiness, stale marker rejection,
gateway readiness withdrawal before termination, no service-account token
automount, `maxUnavailable=1`, exact host-network/capability intent, UDP
hostPort binding, and production rejection of the experimental data-plane
path. It is static packaging evidence only; still run live CNI, kernel
nftables, strongSwan/IPsec XFRM, node-failure, load-balancer, and physical no-bypass
acceptance.

## 7. Create existing Secrets outside Helm

The chart never generates credentials. On a secured administration host, place
the following files in a root-only working directory:

```text
database-password
database-ca.crt
session-secret
field-encryption-key
policy-signing-private.pem
policy-signing-public.pem
tunnel-assertion-private.pem
tunnel-assertion-public.pem
firewall-policy-signing-private.pem
firewall-policy-signing-public.pem
tls.crt
tls.key
tunnel-client-ca.pem
tunnel-client-crl.pem
```

Only for the guarded two-host demo bootstrap lane, also provide:

```text
demo-device-ca.crt
demo-device-ca.key
demo-device-bootstrap-hmac-secret
```

The demo CA key stays cluster-side only for this disposable acceptance lane.
Use a unique CA/key ID and at least 32 cryptographically random bytes in the
HMAC secret. Never reuse these artifacts for production or for HexDNS.

Also pre-create the client release PVC named by
`acceptance.demoBootstrap.clientRelease.existingClaim`. It must contain only
the verified generic release tree, be readable by UID/GID 10001, and support
read-only attachment by every API replica (`ReadOnlyMany`, or storage with
equivalent validated multi-attach semantics). The chart mounts it read-only at
`/run/client-release` and sets `DEMO_CLIENT_DOWNLOAD_ROOT`; it never downloads,
builds, or changes a package at runtime.

All three signing key pairs must be Ed25519: application policy, tunnel
assertion, and firewall snapshot. Their private keys, public keys, and key IDs
must be mutually distinct. Use at least 32 random bytes for session and
field-encryption secrets. Use an enterprise CA-issued TLS certificate whose
SANs contain both `public.fqdn` (administrator portal) and the distinct
`tunnelBroker.publicFqdn` (device/gateway mTLS broker).
`tunnel-client-ca.pem` is the public trust bundle for commissioned device and
gateway client certificates; `tunnel-client-crl.pem` is a current PEM CRL from
that CA. Never copy the CA private key to the cluster or a gateway. Do not put
development trust roots, private keys, or CRLs in Git.

Create the referenced Secrets:

```bash
umask 077
kubectl -n secure-transmission-control create secret generic \
  secure-transmission-api-secrets \
  --from-file=database-password \
  --from-file=database-ca.crt \
  --from-file=session-secret \
  --from-file=field-encryption-key \
  --from-file=policy-signing-private.pem \
  --from-file=policy-signing-public.pem \
  --from-file=tunnel-assertion-private.pem \
  --from-file=tunnel-assertion-public.pem \
  --from-file=firewall-policy-signing-private.pem \
  --from-file=firewall-policy-signing-public.pem

kubectl -n secure-transmission-control create secret generic \
  secure-transmission-web-tls \
  --from-file=tls.crt \
  --from-file=tls.key \
  --from-file=tunnel-client-ca.pem \
  --from-file=tunnel-client-crl.pem
```

When `acceptance.demoBootstrap.enabled=true`, append these arguments to the
`secure-transmission-api-secrets` creation command before creating the Secret:

```bash
  --from-file=demo-device-ca.crt \
  --from-file=demo-device-ca.key \
  --from-file=demo-device-bootstrap-hmac-secret
```

Record the exact CRL digest in the site values before rendering:

```bash
CRL_SHA256="$(sha256sum tunnel-client-crl.pem | awk '{print $1}')"
printf 'client CRL SHA-256: %s\n' "${CRL_SHA256}"
# Set web.clientCrlSha256 to this exact lowercase value in site-values.yaml.
```

The digest is part of the web pod template. This is mandatory: NGINX reads
`ssl_crl` when configuration is loaded, so updating a projected Secret alone
does not update the active revocation list. Broker TLS session caching and
tickets are disabled so a previously authenticated TLS session cannot bypass
a newly loaded CRL.

Restrict Secret write/read RBAC to the release and break-glass operators.
Enable Kubernetes Secret encryption at rest through a separately reviewed
API-server encryption configuration; kubeadm does not enable it in this
package. Back up keys through the site's HSM/escrow procedure.

## 8. Fill and validate site values

Copy the example and replace every sentinel:

```bash
cp site-values.example.yaml site-values.yaml
chmod 0600 site-values.yaml
```

For the first acceptance install, set
`acceptanceEvidenceId: PENDING_ACCEPTANCE`. This value is explicitly rejected
when `deploymentStage` changes to `production`. Keep
`acceptanceEvidenceManifestSha256` set to the lowercase SHA-256 of the verified
`manifest.json`; production validation compares it to the manifest file before
install. Set each prerequisite boolean to `true` only after its named evidence
exists, and set
`dataPlane.nodeResidentSystemdFirewallInstalled: true` only after step 6 has
passed on all four gateway nodes.

Before a production change window, consolidate the signed production evidence
into a single production acceptance dossier:

Before creating that dossier, copy and complete the target packet-path
acceptance contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\target-packet-path-acceptance.example.json `
  .\deploy\kubernetes\commissioning\target-packet-path-acceptance.site.json
node .\scripts\assurance\run-target-packet-path-acceptance-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\target-packet-path-acceptance.site.json `
  --require-no-sentinels
```

That guard is static target-host packet-path evidence. It keeps the production
strongSwan/IPsec version, OpenSSL version, Linux XFRM state/policy/interface
readiness, IKEv2 UDP 500/4500 exposure, Windows IKEv2/IPsec driver evidence,
nftables/conntrack state, gateway/firewall systemd ordering, gateway endpoint
withdrawal on IPsec/XFRM or firewall failure, Windows WFP/protected-DNS state,
direct VIP/backend denial, entitlement denial, rekey/reconnect/restart/failover
/revocation behavior, performance thresholds, monitoring/audit correlation, and
signed network/security acceptance attached to the release.

On every commissioned Linux gateway/firewall node, run the read-only packet-path
collector and retain its output directory in the packet-path evidence bundle:

```bash
node /opt/secure-transmission/current/scripts/assurance/collect-linux-target-packet-path-evidence.mjs \
  --output-directory /var/lib/secure-transmission/acceptance/packet-path/gateway-a \
  --site-id "$SITE_ID" \
  --gateway-id gateway-a \
  --require-xfrm
```

It emits `target-host-inventory.json`,
`gateway-strongswan-ipsec-version-report.json`,
`nftables-conntrack-apply-report.json`, and
`linux-target-packet-path-evidence-summary.json`. The collector stores hashes
and service state; it must not retain OpenVPN profiles, passwords, private keys,
client bundles, raw IPsec keys, shared secrets, or packet payloads.

On every commissioned Windows client target PC used for acceptance, run the
read-only client collector and retain its output directory with the Windows
client evidence bundle:

```powershell
node .\scripts\windows\collect-windows-client-target-evidence.mjs `
  --output-directory .\client\windows\commissioning\evidence\client-pc-01 `
  --site-id "$env:SITE_ID" `
  --device-id client-pc-01 `
  --require-self-checks `
  --service-executable "C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Service.exe" `
  --ui-executable "C:\Program Files\Secure Transmission\SecureTransmission.VpnClient.Ui.exe" `
  --tunnel-transport-executable "C:\Program Files\Secure Transmission\SecureTransmission.IpsecClient.exe" `
  --dns-resolver-executable "C:\Program Files\Secure Transmission\SecureTransmission.ProtectedDns.exe" `
  --configuration-file "C:\ProgramData\Secure Transmission\client-service.json" `
  --installer-manifest "C:\ProgramData\Secure Transmission\installer-evidence.json"
```

It emits `windows-target-host-inventory.json`,
`windows-client-self-check-report.json`, `windows-network-wfp-dns-report.json`,
`windows-certificate-executable-report.json`, and
`windows-client-target-evidence-summary.json`. The collector records hashes,
exit codes, and byte counts only; it must not retain PFX/PKCS#12 files,
private keys, OpenVPN profiles, passwords, client bundles, or packet payloads.
The bundle verifier requires the Windows reports to carry derived target facts:
ready TPM, enabled Secure Boot, service inventory, all seven client
self-checks passing, adapter/route/protected-DNS/WFP rule evidence hashes,
LocalMachine certificate inventory with private-key presence, and signed
service/IKEv2 transport executable evidence.

Assemble the Linux collector output, Windows collector output, and independent
packet-path/manual evidence directory into the flat packet-path evidence bundle.
The assembler copies only exact retained artifact names from explicit source
directories, rejects missing files and duplicate source matches, and then runs
the bundle verifier:

```powershell
node .\scripts\assurance\assemble-target-packet-path-evidence-bundle.mjs `
  --contract .\deploy\kubernetes\commissioning\target-packet-path-acceptance.site.json `
  --linux-directory .\deploy\runtime\tunnel\evidence\packet-path-sources\gateway-a `
  --windows-directory .\deploy\runtime\tunnel\evidence\packet-path-sources\client-pc-01 `
  --evidence-directory .\deploy\runtime\tunnel\evidence\packet-path-sources\manual `
  --output-directory .\deploy\runtime\tunnel\evidence\packet-path-and-ipsec `
  --verification-output .\deploy\runtime\tunnel\evidence\packet-path-and-ipsec\target-packet-path-evidence-bundle-verification.json `
  --require-no-sentinels
```

Before archiving it as `packet-path-and-ipsec-evidence.tar.zst`, you may also
rerun the verifier directly:

```powershell
node .\scripts\assurance\verify-target-packet-path-evidence-bundle.mjs `
  --contract .\deploy\kubernetes\commissioning\target-packet-path-acceptance.site.json `
  --bundle-directory .\deploy\runtime\tunnel\evidence\packet-path-and-ipsec `
  --output .\deploy\runtime\tunnel\evidence\packet-path-and-ipsec\target-packet-path-evidence-bundle-verification.json `
  --require-no-sentinels
```

The verifier rejects missing or extra artifacts by default, rejects retained
artifact names that imply PFX/PKCS#12 files, private keys, OpenVPN profiles,
passwords, client bundles, exported keys, seeds, or other secret material,
validates the known Linux/Windows collector report kinds and pass results,
requires the target packet-path contract to retain the exact top-level,
gateway/firewall target, Windows target, traffic-matrix, resilience-matrix,
performance-threshold, and retained-evidence keys, requires all tunnel,
IPsec/XFRM, no-bypass, and resilience booleans to remain explicitly `true`, and
requires completed-site packet-path SLO thresholds to be numeric and to match
the thresholds embedded in the retained performance report when
`--require-no-sentinels` is used. It hash-binds every retained file for the
production dossier.

Before creating that dossier, copy and complete the operations resilience
acceptance contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\operations-resilience-acceptance.example.json `
  .\deploy\kubernetes\commissioning\operations-resilience-acceptance.site.json
node .\scripts\assurance\run-operations-resilience-acceptance-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\operations-resilience-acceptance.site.json `
  --require-no-sentinels
```

That guard is static operations evidence. It keeps production dashboards and
alerts, SIEM/WORM audit export, audit-chain anchoring, dropped-event and
collector-backpressure alerts, time/certificate/CRL/OCSP expiry alerts,
backup/restore and accepted RPO/RTO, rollback/break-glass drills,
firewall high-water rollback protection, retired signing/ACK-key reuse
rejection, encrypted support-bundle redaction, approved incident transfer, and
customer operations handover attached to the release. Live signed evidence must
still include the SIEM/WORM export, backup/restore, rollback/break-glass, and
support-bundle redaction drill artifacts.

Before creating that dossier, copy and complete the security assurance
acceptance contract:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\security-assurance-acceptance.example.json `
  .\deploy\kubernetes\commissioning\security-assurance-acceptance.site.json
node .\scripts\assurance\run-security-assurance-acceptance-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\security-assurance-acceptance.site.json `
  --require-no-sentinels
```

The guard writes
`deploy/kubernetes/test-evidence/security-assurance-acceptance-guard-<UTC timestamp>.json`
and checks that signed production evidence exists for threat model approval,
independent code review, dependency/supply-chain and cryptographic review,
penetration testing plus retest evidence, key ceremonies, break-glass
credential control, failure/rollback drills, risk-exception acceptance,
operations handover, monitoring/audit retention, and customer acceptance.

Also copy and complete the Windows client hardware/bypass acceptance contract
before the production dossier is signed:

Also copy and complete the Windows client installer/enrollment acceptance
contract before the production dossier is signed:

```powershell
Copy-Item `
  .\client\windows\commissioning\windows-client-installer-enrollment-acceptance.example.json `
  .\client\windows\commissioning\windows-client-installer-enrollment-acceptance.site.json
node .\scripts\windows\run-windows-client-installer-enrollment-acceptance-guard.mjs `
  --contract .\client\windows\commissioning\windows-client-installer-enrollment-acceptance.site.json `
  --require-no-sentinels
```

That guard is static Windows installer and enrollment evidence. It keeps
prompt-free installer-delivered public trust anchors, no PFX/PKCS#12/private
key/bundle-password distribution, target installer-manifest validation,
TPM/RA-backed non-exportable LocalMachine enrollment, returned certificate
chain validation, renewal/revocation and broker revoked-certificate denial,
signed install/update/repair/rollback/uninstall execution, target Windows/TPM
matrix coverage, SIEM/WORM lifecycle correlation, and signed Windows release
approval attached to the release.

Also copy and complete the Windows application-guard/protected-DNS acceptance
contract before the production dossier is signed:

```powershell
Copy-Item `
  .\client\windows\commissioning\windows-client-app-guard-dns-acceptance.example.json `
  .\client\windows\commissioning\windows-client-app-guard-dns-acceptance.site.json
node .\scripts\windows\run-windows-client-app-guard-dns-acceptance-guard.mjs `
  --contract .\client\windows\commissioning\windows-client-app-guard-dns-acceptance.site.json `
  --require-no-sentinels
```

That guard is static Windows app-guard and protected-DNS evidence. It keeps
the signed installer-maintained final executable inventory, Authenticode
publisher approvals, runtime digest recheck, exact ALE_AUTH_CONNECT
application-ID WFP permits, all-process blocks, WFP shape/DACL readback,
selected-user and any-authenticated device modes, WTS isolation, exact
bootstrap DNS to protected-DNS transition, spoofing/denial/exfiltration
negative tests, DoH/DoT/DoQ/QUIC denial, route/adapter/local-admin tamper
evidence, SIEM/WORM correlation, and signed Windows app-guard/DNS acceptance
attached to the release.

```powershell
Copy-Item `
  .\client\windows\commissioning\windows-client-bypass-acceptance.example.json `
  .\client\windows\commissioning\windows-client-bypass-acceptance.site.json
node .\scripts\windows\run-windows-client-bypass-acceptance-guard.mjs `
  --contract .\client\windows\commissioning\windows-client-bypass-acceptance.site.json `
  --require-no-sentinels
```

That guard is static Windows release evidence. It keeps the target hardware
matrix, supported Windows builds, TPM/Secure Boot posture, no-PFX/no-password
enrollment, exact signed executable/WFP parity, protected DNS transition,
IPv4/IPv6/DoH/DoT/DoQ/QUIC leak denial, route/adapter/sleep/process/local-admin
and hostile-driver bypass tests, IKEv2/IPsec exact gateway binding, SIEM/WORM
correlation, and signed customer/security acceptance attached to the release.

Also copy and complete the Windows client production promotion handoff before
the production dossier is signed:

```powershell
Copy-Item `
  .\client\windows\commissioning\windows-client-production-promotion.example.json `
  .\client\windows\commissioning\windows-client-production-promotion.site.json
node .\scripts\windows\run-windows-client-production-promotion-guard.mjs `
  --contract .\client\windows\commissioning\windows-client-production-promotion.site.json `
  --require-no-sentinels
```

That guard is static Windows client production-promotion evidence. It ties the
release, installer/enrollment, app-guard/protected-DNS, and hardware/bypass
gates into one final handoff for IdP/MFA, no-PFX TPM-backed enrollment,
IKEv2/IPsec target packet path, protected DNS, WFP no-bypass, signed package
lifecycle, SIEM/WORM, and owner/customer signoff. It does not replace live
signed target-PC evidence or independent bypass testing.

Also copy and complete the gateway fleet lifecycle acceptance contract before
the production dossier is signed:

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\gateway-fleet-lifecycle-acceptance.example.json `
  .\deploy\kubernetes\commissioning\gateway-fleet-lifecycle-acceptance.site.json
node .\scripts\assurance\run-gateway-fleet-lifecycle-acceptance-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\gateway-fleet-lifecycle-acceptance.site.json `
  --require-no-sentinels
```

That guard is static gateway/fleet evidence. It keeps per-gateway endpoint
mapping, no shared UDP VIP, unique gateway ID/address binding, disabled-by-
default gateway discovery, named-MFA administrator activate/drain/disable,
audit-chained lifecycle events, bounded heartbeat lease freshness, exact
firewall ACK freshness, commissioned capacity matching, endpoint withdrawal,
fresh gateway-bound failover assertions, token-revocation lease invalidation,
300-session surviving capacity, no-bypass during failover, monitoring export,
and signed network/platform owner acceptance attached to the release.

```powershell
Copy-Item `
  .\deploy\kubernetes\commissioning\production-acceptance-dossier.example.json `
  .\deploy\kubernetes\commissioning\production-acceptance-dossier.site.json
node .\scripts\assurance\run-production-acceptance-dossier-guard.mjs `
  --contract .\deploy\kubernetes\commissioning\production-acceptance-dossier.site.json `
  --require-no-sentinels
node .\scripts\assurance\run-production-promotion-preflight-guard.mjs `
  --site-values .\deploy\kubernetes\site-values.yaml `
  --dossier .\deploy\kubernetes\commissioning\production-acceptance-dossier.site.json `
  --external-access-contract .\deploy\kubernetes\external-access\external-access-commissioning.site.json `
  --offline-lock .\deploy\kubernetes\offline\artifacts.lock.tsv `
  --manifest .\deploy\runtime\tunnel\evidence\local-proof-pack-<UTC> `
  --require-no-sentinels
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\assurance\verify-production-dossier-static-guard-evidence.ps1 `
  -DossierPath .\deploy\kubernetes\commissioning\production-acceptance-dossier.site.json `
  -ArtifactRoot .\deploy\runtime\production-dossier-artifacts `
  -OutputPath .\deploy\runtime\production-dossier-artifacts\static-guard-evidence.json
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\assurance\verify-production-dossier-artifact-custody.ps1 `
  -DossierPath .\deploy\kubernetes\commissioning\production-acceptance-dossier.site.json `
  -ArtifactRoot .\deploy\runtime\production-dossier-artifacts `
  -OutputPath .\deploy\runtime\production-dossier-artifacts\artifact-custody.json
Copy-Item `
  .\deploy\kubernetes\commissioning\production-dossier-signer-policy.example.json `
  .\deploy\kubernetes\commissioning\production-dossier-signer-policy.site.json
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\assurance\verify-production-dossier-signer-policy.ps1 `
  -DossierPath .\deploy\kubernetes\commissioning\production-acceptance-dossier.site.json `
  -SignerPolicyPath .\deploy\kubernetes\commissioning\production-dossier-signer-policy.site.json `
  -OutputPath .\deploy\runtime\production-dossier-artifacts\signer-policy.json
Copy-Item `
  .\deploy\kubernetes\commissioning\production-dossier-signature-report-policy.example.json `
  .\deploy\kubernetes\commissioning\production-dossier-signature-report-policy.site.json
Copy-Item `
  .\deploy\kubernetes\commissioning\production-dossier-signature-report-generation.example.json `
  .\deploy\kubernetes\commissioning\production-dossier-signature-report-generation.site.json
# Fill one generation-manifest entry per live dossier report, then generate all
# retained signature-verification reports in one run. Replace the verifier path
# and JSON argument template with the site's approved cosign/minisign/GPG/CMS
# or HSM-backed verification command.
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\assurance\write-production-dossier-signature-report-set.ps1 `
  -DossierPath .\deploy\kubernetes\commissioning\production-acceptance-dossier.site.json `
  -GenerationManifestPath .\deploy\kubernetes\commissioning\production-dossier-signature-report-generation.site.json `
  -ArtifactRoot .\deploy\runtime\production-dossier-artifacts `
  -OutputPath .\deploy\runtime\production-dossier-artifacts\signature-report-generation.json
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\assurance\verify-production-dossier-signature-reports.ps1 `
  -DossierPath .\deploy\kubernetes\commissioning\production-acceptance-dossier.site.json `
  -SignerPolicyPath .\deploy\kubernetes\commissioning\production-dossier-signer-policy.site.json `
  -SignatureReportPolicyPath .\deploy\kubernetes\commissioning\production-dossier-signature-report-policy.site.json `
  -ArtifactRoot .\deploy\runtime\production-dossier-artifacts `
  -OutputPath .\deploy\runtime\production-dossier-artifacts\signature-reports.json
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\scripts\assurance\run-production-dossier-verification-suite.ps1 `
  -DossierPath .\deploy\kubernetes\commissioning\production-acceptance-dossier.site.json `
  -ArtifactRoot .\deploy\runtime\production-dossier-artifacts `
  -SignerPolicyPath .\deploy\kubernetes\commissioning\production-dossier-signer-policy.site.json `
  -SignatureReportPolicyPath .\deploy\kubernetes\commissioning\production-dossier-signature-report-policy.site.json `
  -SignatureReportGenerationManifestPath .\deploy\kubernetes\commissioning\production-dossier-signature-report-generation.site.json `
  -SiteValuesPath .\deploy\kubernetes\site-values.yaml `
  -ExternalAccessContractPath .\deploy\kubernetes\external-access\external-access-commissioning.site.json `
  -OfflineLockPath .\deploy\kubernetes\offline\artifacts.lock.tsv `
  -EvidenceManifestPath .\deploy\runtime\tunnel\evidence\local-proof-pack-<UTC> `
  -OutputDirectory .\deploy\runtime\production-dossier-verification
```

The production promotion preflight is intentionally stricter than a hash
comparison. It also rejects a handoff until the completed external-access
contract is present, its portal/broker `allowedSourceCidrs` exactly match
`public.adminPortalAllowedCidrs`, the four project workload image references
in `site-values.yaml` exactly match the offline lock runtime references and
canonical digests, every `sitePrerequisites` flag is true, at least four unique
tunnel gateways have matching pool and endpoint bindings, and the configured
N+1 capacity still preserves at least 300 sessions after one gateway node is
lost with `maxConcurrentAuthorizationsPerGateway` no higher than
`sessionsPerGatewayNode`.

The dossier must name the same `acceptanceEvidenceId` and
`acceptanceEvidenceManifestSha256` used in production Helm values, the local
proof manifest, every static commissioning guard, and every
signed live acceptance report: API/PostgreSQL HA, operations resilience,
IdP/MFA, CA/CRL/OCSP,
broker edge mTLS/CRL rollover,
administrator jump-host posture, load-balancer source-IP/SNI preservation,
physical no-bypass, Linux gateway/firewall target hosts, strongSwan/IPsec XFRM packet
path, 300-user failover/soak, gateway fleet lifecycle failover, signed Windows
client, TPM/WFP bypass tests, Windows client hardware bypass matrix tests,
offline supply-chain signatures/SBOMs, SIEM/WORM audit export,
backup/restore, rollback/break-glass, threat model, and penetration testing.
Each live evidence record must carry the report ID, artifact path or bundle
name, SHA-256, detached signature or signed-report reference, signer, accepted
UTC timestamp, and `result: pass`.
The static-guard-evidence verifier is the local guard-output gate for the
signed site dossier: every required `staticGuardEvidenceRequired` entry must
exactly match the shared production dossier contract and exist under the
approved artifact root, parse as JSON, contain no placeholders, carry a `kind`,
and either report `result: pass`/`success` or be a recognized demo evidence
manifest.
That recognized manifest must include a self-described `artifact_count` that
`verify-demo-evidence-manifest.ps1` compares against independently counted hash
checks, so retained-evidence drift fails closed before production handoff.
The production-promotion preflight also parses the supplied manifest and fails
before install unless the manifest kind is
`secure-transmission.demo-evidence-manifest.v1` and `artifact_count` records at
least forty retained artifact hashes. A full local proof-pack manifest records
the Kubernetes HA render and production guard artifacts when Helm is available.
A manifest generated with `-SkipHaRender` is still locally hash-verifiable and
may satisfy the artifact-count preflight, but it explicitly records the HA
render and Kubernetes production guard evidence as skipped; it must not be used
as proof that those render gates ran.
The artifact-custody verifier is the local file-integrity gate for the signed
site dossier: the `staticGuardEvidenceRequired`, `liveAcceptanceEvidenceRequired`,
and `retainedProductionDossierArtifacts` surfaces must exactly match the shared
production dossier contract before any custody proof is accepted. Every static
guard file, live report artifact, detached signature path, and retained dossier
artifact must exist under the approved artifact root, every static guard
artifact path must be unique, every live report must have a unique report ID,
artifact path, and signature reference, and every live artifact must hash to
the SHA-256 recorded in the dossier. It rejects
placeholders, path traversal, duplicated live evidence, and live evidence
artifact names that look like static guard output, demo evidence, local
proof-pack summaries, commissioning examples, or `test-evidence` files before
production handoff.
Before the final suite, assemble the signed production dossier artifact root
from the static guard output directory, live evidence directories, generated
signature-report directory, packet-path bundle output, and any other retained
evidence directories:

```powershell
node .\scripts\assurance\assemble-production-dossier-artifact-set.mjs `
  --dossier .\deploy\kubernetes\commissioning\production-acceptance-dossier.site.json `
  --source-directory .\deploy\runtime\production-dossier-sources\static `
  --source-directory .\deploy\runtime\production-dossier-sources\live `
  --source-directory .\deploy\runtime\production-dossier-sources\signatures `
  --source-directory .\deploy\runtime\tunnel\evidence\packet-path-and-ipsec `
  --output-directory .\deploy\runtime\production-dossier-artifacts `
  --custody-output .\deploy\runtime\production-dossier-verification\production-dossier-artifact-custody-assembly-verification.json `
  --assembly-output .\deploy\runtime\production-dossier-verification\production-dossier-artifact-set-assembly.json `
  --require-no-sentinels
```

The assembler copies the completed dossier itself as
`production-acceptance-dossier.json`, first requires the static guard evidence
keys, live acceptance evidence keys, and retained artifact list to exactly match
the shared production dossier contract, copies every referenced static, live,
signature, and retained artifact into one local artifact root, rejects duplicate
source matches, rejects secret-material-looking artifact names, and immediately
runs `verify-production-dossier-artifact-custody.ps1` over the assembled root.
The signer-policy verifier is the local authority gate for the same completed
site dossier: each live acceptance report must map to an approved owner role,
`signedBy` must be one of that role's approved principals, `acceptedAtUtc` must
be recent according to `maximumEvidenceAgeDays`, every required owner role
must be present in the site signer policy, and each approved principal may
belong to only one owner role. The completed dossier live-evidence keys and
the signer policy's live-evidence mapping keys must exactly match the shared
production dossier contract. Each live report must also have a non-empty
unique report ID, artifact name, and signature reference. It rejects live
evidence artifact or
signature-reference names that imply PFX/PKCS#12, private-key, client-bundle,
password-bundle, secret-bundle, raw-key/seed/secret, or exported-key material,
and rejects live evidence artifact names that look like static guard, demo,
proof-pack, commissioning, example, or `test-evidence` material, so the
signer-authority check remains fail-closed when run standalone.
The signature-report verifier is the local cryptographic-evidence custody gate:
the live evidence record keys must exactly match the shared production dossier
contract, and each live evidence record's `signature` field must point to a retained
`secure-transmission.signature-verification-report.v1` JSON report under the
artifact root. That report must name an accepted verifier tool such as cosign,
minisign, GPG, OpenSSL CMS, or the site's HSM-backed verifier, name an accepted
signer key ID for the `signedBy` principal, be recent according to
`maximumSignatureReportAgeDays`, and hash-bind both the live evidence artifact
and its detached signature artifact. Each accepted signer key ID must belong to
only one approved principal. This project verifier checks the retained
verification records and file hashes; the site signature ceremony must still
execute the real cryptographic verifier and retain its output.
The signature-report verifier also rejects static/demo/proof-pack/test-looking
names in both the dossier live artifact and the artifact named inside each
retained verification report.
Before generating or verifying signatures, run the read-only live-evidence
readiness checklist:

```powershell
node .\scripts\assurance\write-production-dossier-live-evidence-readiness.mjs `
  --dossier .\deploy\kubernetes\commissioning\production-acceptance-dossier.site.json `
  --artifact-root .\deploy\runtime\production-dossier-artifacts `
  --signer-policy .\deploy\kubernetes\commissioning\production-dossier-signer-policy.site.json `
  --signature-report-policy .\deploy\kubernetes\commissioning\production-dossier-signature-report-policy.site.json `
  --generation-manifest .\deploy\kubernetes\commissioning\production-dossier-signature-report-generation.site.json `
  --output .\deploy\runtime\production-dossier-verification\production-dossier-live-evidence-readiness.json `
  --require-no-sentinels
```

It reports every missing live artifact, signature-verification report, detached
signature artifact, signer-policy mapping, accepted signature-report key
mapping, and generation-manifest entry in one JSON report. It also reports if
the completed dossier live-evidence keys or the signer-policy live-evidence
mapping keys drift from the shared production dossier contract. It rejects
invalid UTC timestamps, future-dated live evidence outside the bounded clock
skew, live evidence older than `maximumEvidenceAgeDays`, signature report
policies without a bounded `maximumSignatureReportAgeDays`, and retained
signature-verification reports older than that policy. It does not execute
signature verifiers, sign artifacts, run live tests, or replace the final
custody/signature/signer-policy gates.
The report also includes `product_requirement_live_evidence_readiness`, an
eight-row map from the original administrator/device/user/application,
no-direct-access, no-PFX enrollment, MFA, encrypted-tunnel rotation, 300-user
HA, on-prem HA, and offline-custody promises to the live evidence records that
are still missing or failing.
For the production IdP/MFA live report, the readiness checklist also requires
`productionIdentityPkiAcceptanceGuardPassed: true` and a retained
`productionIdentityPkiAcceptanceGuardResult` semantic artifact. It parses that
artifact as
`secure-transmission.production-identity-pki-acceptance-guard-result.v1` and
requires `result: pass`, all guard checks passing, complete production IdP/MFA,
device-certificate, admin user/device/application access, PKI revocation
monitoring summaries, 18 unique retained evidence artifacts, and zero
secret-bundle artifact names.
For the administrator jump-host/device posture live report, the readiness
checklist also requires `adminControlPlaneAcceptanceGuardPassed: true` and a
retained `adminControlPlaneAcceptanceGuardResult` semantic artifact. It parses
that artifact as
`secure-transmission.admin-control-plane-acceptance-guard-result.v1` and
requires `result: pass`, all guard checks passing, commissioned admin source
CIDR, jump-host, administrator-device, Kubernetes ingress, admin posture, 16
unique retained evidence artifacts, and zero secret-bundle summaries.
For the broker edge mTLS/CRL rollover live report, the readiness checklist also
requires `brokerEdgeMtlsCrlAcceptanceGuardPassed: true` and a retained
`brokerEdgeMtlsCrlAcceptanceGuardResult` semantic artifact. It parses that
artifact as
`secure-transmission.broker-edge-mtls-crl-acceptance-guard-result.v1` and
requires `result: pass`, all guard checks passing, SNI load-balancer, NGINX
mTLS, CRL/revocation rollover summaries, 16 unique retained evidence artifacts,
and zero secret-bundle summaries.
For the gateway fleet lifecycle failover live report, the readiness checklist
also requires `gatewayFleetLifecycleAcceptanceGuardPassed: true` and a retained
`gatewayFleetLifecycleAcceptanceGuardResult` semantic artifact. It parses that
artifact as
`secure-transmission.gateway-fleet-lifecycle-acceptance-guard-result.v1` and
requires `result: pass`, all guard checks passing, four gateway/firewall
workers across at least three failure domains, bounded heartbeat/lease timing,
administrator activate/drain/disable lifecycle evidence, failover/no-bypass
policy summaries, 14 unique retained evidence artifacts, and zero
secret-material artifact names.
For the strongSwan/IPsec packet-path live report, the readiness checklist also
requires `packetPathEvidenceBundleVerified: true` and a retained
`targetPacketPathBundleVerification` semantic evidence artifact so the signed
production dossier carries the verified packet-path bundle forward. The
readiness checklist parses that artifact as
`secure-transmission.target-packet-path-evidence-bundle-verification.v1` and
requires `result: pass`, all verifier checks passing, and 23 retained
packet-path artifact hashes.
For the 300-user HA live report, the readiness checklist also requires
`vpnHaTrafficAcceptanceGuardPassed: true` and a retained
`vpnHaTrafficAcceptanceGuardResult` semantic artifact. It parses that artifact
as `secure-transmission.vpn-ha-traffic-acceptance-guard-result.v1` and requires
`result: pass`, all guard checks passing, and a 300-session N+1 capacity
summary with gateway admission caps no higher than the per-gateway session
limit, 15 unique retained evidence artifacts, and zero secret-material artifact
names.
For the physical no-bypass live report, the readiness checklist also requires
`physicalNoBypassExternalAccessGuardPassed: true` and a retained
`externalAccessContractGuardResult` semantic artifact. It parses that artifact
as `secure-transmission.external-access-contract-guard-result.v1` and requires
`result: pass`, all guard checks passing, four per-gateway endpoints across at
least three zones, a 14-row direct-denial matrix, 10 unique no-bypass artifacts,
and zero secret-material artifact names.
For the Windows installer/enrollment live report, the readiness checklist also
requires `windowsInstallerEnrollmentAcceptanceGuardPassed: true` and a retained
`windowsInstallerEnrollmentAcceptanceGuardResult` semantic artifact. It parses
that artifact as
`secure-transmission.windows-client-installer-enrollment-acceptance-guard-result.v1`
and requires `result: pass`, all guard checks passing, complete no-PFX/no-password
installer, TPM enrollment, certificate lifecycle, package lifecycle, target
matrix summaries, 14 unique retained evidence artifacts, and zero secret-bundle
artifact names.
Use `write-production-dossier-signature-report-set.ps1` with the completed
generation manifest to generate every report in one run. It requires both the
completed dossier and generation manifest to carry exactly the shared
production dossier live-evidence contract, preflights every live artifact,
detached signature artifact, and report-output path for uniqueness plus
secret-bundle-like names and static/demo/proof-pack/test live-artifact names
before writing anything, invokes `write-production-dossier-signature-report.ps1`
for each dossier live report only after that preflight succeeds, and records a
batch summary. The single-report
writer executes the approved detached-signature verifier command with timeout,
artifact-root path containment, placeholder rejection, and SHA-256 binding, then
records the verifier executable, expanded argument list, exit code, and verifier
stdout/stderr hashes in the retained report. The writer rejects verifier
executables or argument tokens that name PFX/PKCS#12, private-key,
client-bundle, password-bundle, secret-bundle, raw-key/seed/secret, or
exported-key material. When run standalone, it also rejects an `ArtifactPath`
that looks like static guard, demo, proof-pack, commissioning, example, or
`test-evidence` material; the signature ceremony should pass only approved
public verification material to the verifier. The dossier-wide verifier then checks
every generated report against the signer/key/tool policy.
Use `run-production-dossier-verification-suite.ps1` for the final operator
handoff. It orchestrates the static dossier guard, optional artifact-set
assembly from `-ArtifactSourceDirectory` inputs, static guard evidence
verification, optional batch signature report generation, artifact custody,
signer-policy verification, signature report verification, and optional
Helm/site-values, completed external-access contract, offline artifact lock,
and manifest production preflight into one retained evidence directory. Use
`-ArtifactSourceDirectory` only when signature verification reports have already
been generated and signed; the suite rejects combining artifact-source assembly
with `-SignatureReportGenerationManifestPath` because generated signature
reports would not exist when the assembler performs custody verification. If
any of `-SiteValuesPath`, `-ExternalAccessContractPath`, `-OfflineLockPath`, or
`-EvidenceManifestPath` is supplied, all four must be supplied so the final
production-promotion preflight cannot be accidentally skipped halfway. The
retained `summary.json` also exposes top-level acceptance/preflight counters,
including the production acceptance dossier guard check count and, when
preflight is supplied, the production-promotion preflight check and
synthetic-negative-case counts.
For a local proof-pack handoff, also run
`verify-local-proof-pack-summary.ps1` against the proof-pack directory or
`summary.json`; it hash-binds the summary to the verified manifest, requires the
post-manifest production site preflight to run with site mode enabled, and
checks the no-sentinel promotion-manifest fixture plus site-values, dossier,
external-access contract, offline-lock, and manifest hash inputs. The full local
proof-pack runner retains that successful verifier result as
`summary-verification.json` in the proof-pack directory.
The Bash production validators, offline installer, and PowerShell production
dossier verification suite accept either a direct manifest file or a proof-pack
directory. Directory inputs must include `summary.json` with
`kind: secure-transmission.local-proof-pack.v1` and `result: success`; failed
or incomplete proof-pack directories are rejected before their embedded
`demo-evidence-manifest/manifest.json` can be bound to production site values.
The production acceptance dossier guard is static; it blocks an incomplete
release dossier but does not replace the live signed evidence. The production
promotion preflight guard is cross-platform; it blocks a production change
window when Helm site values, the completed external-access contract, the
offline image lock, the dossier, and the verified manifest SHA-256 do not all
match.

Use the exact digest references from the offline lock. Point database egress
to the PostgreSQL VIP `/32`. Set `networkPolicy.ingressAllowedCidrs` to the
immediate L4 load-balancer address(es), never the administrator workstation
CIDR: this list is both the pod-ingress boundary and, when PROXY v2 is enabled,
the exact NGINX `set_real_ip_from` trust inventory. Keep the end-client
management addresses in `public.adminPortalAllowedCidrs`. Set
`networkPolicy.nodeCidrs` to the node health-check source network only.
`TRUST_PROXY` must be a fixed pod CIDR or proxy boundary, never unrestricted
`true`. Set `tunnelBroker.mtlsProxyCidrs` to the exact web proxy pod CIDR(s)
that can directly reach the API. CIDR values must be
canonical network addresses without host bits, such as `10.244.0.0/16`, not
`10.244.1.7/16`; the API fails startup if the trusted proxy boundary is
ambiguous. The API NetworkPolicy admits only web pods; gateway agents use the
commissioned public HTTPS FQDN, where NGINX validates their client certificate
and CRL status before forwarding a certificate-bound request.

The chart creates three independent HTTPS Services and sockets:

- `secure-transmission-web`: `controlIngress.nodePort` -> `admin-https` on
  container port `8446`;
- `secure-transmission-access`: `accessIngress.nodePort` -> `access-https` on
  container port `8443` for the enrolled-device browser, demo OIDC, and first
  device-certificate enrollment surfaces;
- `secure-transmission-broker`: `tunnelBroker.ingress.nodePort` ->
  `broker-https` on `tunnelBroker.listenPort` (the supplied value is `8447`).

The broker Service is present only while `tunnelBroker.enabled=true`. All
NodePorts must be distinct. All three Services use `externalTrafficPolicy: Local`,
so a load balancer must select only nodes with a Ready local web endpoint.
The ingress modes are:

- `NodePort`: the external L4 portal load balancer targets `nodePort` on
  control-workload nodes; `externalTrafficPolicy: Local` preserves source and
  stops routing through nodes without a Ready local web endpoint.
- `ClusterIP`: only when a separately supplied in-cluster ingress/load-balancer
  can reach ClusterIP. That controller is not part of this chart.

There is no `externalIPs` escape hatch. If ordinary HAProxy TCP proxying is
used, enable `edgeProxyProtocol.enabled: true` and keep `version: v2`. NGINX
then requires a PROXY preamble on all three Kubernetes edge sockets and restores
the client address only when the immediate sender belongs to
`networkPolicy.ingressAllowedCidrs`. Keep this feature disabled for a
source-transparent/DSR load balancer that sends no PROXY header. A mismatch is
intentionally fail-closed: direct TLS cannot be spoken to a PROXY-enabled
NodePort, and a PROXY header is invalid on a disabled listener.

Validate with the locked local tools and schema directory:

```bash
export HELM_BIN=/opt/offline-tools/helm
export KUBECONFORM_BIN=/opt/offline-tools/kubeconform
export KUBECONFORM_SCHEMA_DIR=/opt/offline-tools/kubernetes-json-schema
export KUBECONFORM_SCHEMA_VERSION=master
validation/validate-site-values.sh site-values.yaml \
  deploy/runtime/tunnel/evidence/local-proof-pack-<UTC> \
  external-access/external-access-commissioning.site.json
```

The schema bundle must be the exact commit and archive SHA-256 recorded in the
offline lock. The upstream schema registry had not published a `v1.36.3`
directory when this package was authored, so the pinned current `master`
standalone strict schemas are used as a second check; Helm still renders with
Kubernetes version `1.36.3`. A connected, authenticated
`kubectl apply --dry-run=server` against the commissioned v1.36.3 API server is
the final API-admission validation before install.

## 9. Install from the verified local bundle

First run server-side dry-run with the rendered package:

```bash
helm template secure-transmission \
  BUNDLE/charts/secure-transmission-0.1.0.tgz \
  --namespace secure-transmission-control \
  --kube-version 1.36.3 \
  --values site-values.yaml |
kubectl apply --dry-run=server -f -
```

Then use the offline installer:

```bash
offline/install-chart.sh BUNDLE site-values.yaml \
  deploy/runtime/tunnel/evidence/local-proof-pack-<UTC> \
  external-access/external-access-commissioning.site.json
```

It verifies every bundle checksum, extracts the locked Helm binary locally,
rejects duplicate lock rows, missing required tool/chart/image rows, unsafe
payload paths, and symlinked payloads, requires the four project image
references in `site-values.yaml` to exactly match the locked runtime
references and canonical digests,
requires the production `acceptanceEvidenceManifestSha256` to match the
supplied manifest or proof pack, validates the completed external-access
contract against `public.adminPortalAllowedCidrs`, renders the locked chart
with Kubernetes capability `1.36.3`, rejects `externalIPs` and mutable
tag-only workload images, and performs `helm upgrade --install --atomic
--wait --wait-for-jobs`. It does not update dependencies, pull a chart, or
fetch a tool. Pod
`imagePullPolicy: Never` keeps image acquisition offline.

The migration Job runs before install/upgrade with its own ServiceAccount and
database/DNS-only egress policy. A failed migration stops the release before
the API rollout.

## 10. Commission portal and gateway load balancers

Publish the administrator/access name and broker name on the same external
TCP/443 VIP only through SNI-aware L4 pass-through. For the shared
administrator/access FQDN, route approved administrator source CIDRs to
`secure-transmission-web` NodePort `32443` and managed-client source CIDRs to
`secure-transmission-access` NodePort `32445`. Route the broker SNI to
`secure-transmission-broker` NodePort `32444`. The three Services select the
same Ready web pods but terminate on distinct NGINX sockets. The administrator
and managed-client source ranges must be non-overlapping, and no default route
may expose any NodePort directly.

The following HAProxy shape is complete for the supplied NodePorts. Replace
the VIP, FQDNs, and node addresses. `send-proxy-v2` is mandatory only when the
matching site values set `edgeProxyProtocol.enabled: true`:

```haproxy
global
  log /dev/log local0
  user haproxy
  group haproxy
  daemon

defaults
  log global
  mode tcp
  option tcplog
  timeout connect 5s
  timeout client  60s
  timeout server  60s

frontend secure_transmission_https
  bind 10.20.10.5:443
  mode tcp
  tcp-request inspect-delay 5s
  tcp-request content accept if { req.ssl_hello_type 1 }
  acl st_admin_sni  req.ssl_sni -i securetransmission.example.internal
  acl st_broker_sni req.ssl_sni -i broker.securetransmission.example.internal
  acl st_admin_src  src 10.20.30.25/32
  acl st_client_src src 10.20.40.0/24
  tcp-request content reject if !st_admin_sni !st_broker_sni
  tcp-request content reject if st_admin_sni !st_admin_src !st_client_src
  use_backend secure_transmission_broker if st_broker_sni
  use_backend secure_transmission_admin if st_admin_sni st_admin_src
  use_backend secure_transmission_access if st_admin_sni st_client_src
  default_backend secure_transmission_admin

backend secure_transmission_admin
  mode tcp
  balance roundrobin
  option tcp-check
  default-server inter 3s fall 3 rise 2
  server k8s-control-a 10.20.20.11:32443 check send-proxy-v2
  server k8s-control-b 10.20.20.12:32443 check send-proxy-v2

backend secure_transmission_broker
  mode tcp
  balance roundrobin
  option tcp-check
  default-server inter 3s fall 3 rise 2
  server k8s-control-a 10.20.20.11:32444 check send-proxy-v2
  server k8s-control-b 10.20.20.12:32444 check send-proxy-v2

backend secure_transmission_access
  mode tcp
  balance roundrobin
  option tcp-check
  default-server inter 3s fall 3 rise 2
  server k8s-control-a 10.20.20.11:32445 check send-proxy-v2
  server k8s-control-b 10.20.20.12:32445 check send-proxy-v2
```

These connection checks inherit the server line's PROXY-v2 encapsulation and
withdraw nodes without a Ready local endpoint. They are transport checks, not
substitutes for the TLS/mTLS commissioning probes below. Do not override a
check address or port unless the HAProxy configuration also explicitly keeps
the PROXY header on that health check.

Configure the Kubernetes values consistently:

```yaml
public:
  adminPortalAllowedCidrs:
    - 10.20.30.25/32       # the real administrator workstation

networkPolicy:
  ingressAllowedCidrs:
    - 10.20.10.5/32        # the immediate HAProxy sender
  nodeCidrs:
    - 10.20.20.0/24        # kubelet health sources only

controlIngress:
  type: NodePort
  servicePort: 443
  nodePort: 32443
  externalTrafficPolicy: Local

accessIngress:
  type: NodePort
  servicePort: 443
  nodePort: 32445
  externalTrafficPolicy: Local

tunnelBroker:
  publicFqdn: broker.securetransmission.example.internal
  publicPort: 443
  listenPort: 8447
  ingress:
    type: NodePort
    servicePort: 443
    nodePort: 32444
    externalTrafficPolicy: Local

edgeProxyProtocol:
  enabled: true
  version: v2
```

HAProxy does not terminate or re-encrypt live TLS. It reads only the ClientHello
needed for SNI routing, then forwards the original TLS stream after its PROXY
v2 preamble. NGINX trusts that preamble only from
`networkPolicy.ingressAllowedCidrs`, restores the real client address, and
applies `public.adminPortalAllowedCidrs` to that restored address. The portal
listener never requests a client certificate. The broker listener requires a
current commissioned client certificate and validates the mounted CA and CRL.
Each listener also has a rejecting default TLS server, so a wrong/no SNI is
rejected even if the load balancer is misrouted.

Before DNS publication, run all probes through the public VIP from their
actual source networks:

```bash
VIP=10.20.10.5
ADMIN_FQDN=securetransmission.example.internal
BROKER_FQDN=broker.securetransmission.example.internal

curl --fail --silent --show-error \
  --cacert site-root-ca.pem \
  --resolve "${ADMIN_FQDN}:443:${VIP}" \
  "https://${ADMIN_FQDN}/" >/dev/null

openssl s_client \
  -connect "${VIP}:443" \
  -servername "${BROKER_FQDN}" \
  -CAfile site-root-ca.pem \
  -cert commissioned-broker-probe.crt \
  -key commissioned-broker-probe.key \
  -verify_return_error </dev/null >/dev/null

if openssl s_client \
  -connect "${VIP}:443" \
  -servername "${BROKER_FQDN}" \
  -CAfile site-root-ca.pem \
  -verify_return_error </dev/null >/dev/null 2>&1; then
  echo 'FAIL: broker accepted a client without mTLS' >&2
  exit 1
fi

if openssl s_client -connect "${VIP}:443" -noservername \
  -CAfile site-root-ca.pem </dev/null >/dev/null 2>&1; then
  echo 'FAIL: edge accepted a no-SNI TLS handshake' >&2
  exit 1
fi
```

Repeat the portal request from a source outside
`public.adminPortalAllowedCidrs` and require rejection. Revoke the broker probe
certificate, roll `web.clientCrlSha256`, wait for the zero-unavailable web
rollout, and require the same broker probe to fail on every backend. Capture
NGINX access/audit evidence showing the administrator's original address, not
the HAProxy address. Also confirm with the commissioned CNI that the
NetworkPolicy observes the immediate HAProxy address; Kubernetes documents
that source-IP behavior can depend on Service traffic policy and network
implementation.

The relevant protocol boundaries are documented by the
[NGINX real-IP module](https://nginx.org/en/docs/http/ngx_http_realip_module.html),
[HAProxy configuration manual](https://www.haproxy.com/documentation/haproxy-configuration-manual/latest/),
and [Kubernetes source-IP guidance](https://kubernetes.io/docs/tutorials/services/source-ip/).
Prove that an L7/TLS termination listener, a direct API connection, a direct
NodePort connection without the required PROXY preamble, a wrong SNI, an
unapproved administrator source, an untrusted PROXY sender, and a missing,
expired, or revoked broker client certificate are all rejected.

Completed external-access contracts must express portal/broker
`allowedSourceCidrs` as canonical CIDRs, such as `198.51.100.0/24` or
`198.51.100.7/32` for one admin host. Bare addresses and host-bit CIDRs such as
`198.51.100.7/24` are rejected by the external-access guard. For a completed
site copy, run the guard with both `--contract external-access-commissioning.site.json`
and `--site-values site-values.yaml`; the portal/broker CIDRs in the contract
must exactly match `public.adminPortalAllowedCidrs` in the Kubernetes values.

For gateways, use four independent node addresses. Commission and publish an
immutable endpoint-to-`gateway_id` mapping, and put those exact endpoints and
IDs in the client failover profile. Tunnel assertions are gateway-ID-bound, so
one ordinary UDP VIP that may arbitrarily select any gateway is invalid and
will cause correct assertion rejection. A load balancer or BGP controller may
advertise each per-gateway endpoint only while that node's local gateway and
local firewall are healthy. In experimental DaemonSet mode, each advertised
node address must use its Ready local NodePort endpoint and must never
`publishNotReadyAddresses`. In systemd mode, the site health adapter must
combine gateway, IKEv2/NAT-T listener, XFRM, firewall lease, and
protected-interface checks.

Protected application VIPs must be routed only behind the gateway/firewall
path. Backend firewalls accept application traffic only from that protected
path. A client on the LAN, control network, or Kubernetes pod network must have
no direct path to an application VIP. Production acceptance must test every
source class listed in the site contract against both the protected
application VIP and the backend address: LAN clients, admin network,
Kubernetes pod network, Kubernetes node network, non-tunnel client network,
backup/monitoring network, and identity/DNS network. Retain packet captures
and firewall-log correlation for the denied attempts, plus a positive test
showing the same application works through the gateway/firewall path.

For every protected application backend, retain the route table and host
firewall evidence proving the default gateway and host policy force traffic
through the protected firewall path. The load balancer must preserve source IP
for portal/admin allow-listing and protected-path no-bypass tests; NAT or proxy
behavior that hides the tested source class invalidates the evidence unless the
site contract records an approved equivalent enforcement point.

Record this external entry-point design in a site contract before publishing
DNS or load-balancer advertisements:

```powershell
Copy-Item `
  .\deploy\kubernetes\external-access\external-access-commissioning.example.json `
  .\deploy\kubernetes\external-access\external-access-commissioning.site.json
node .\scripts\assurance\run-external-access-contract-guard.mjs `
  --contract .\deploy\kubernetes\external-access\external-access-commissioning.site.json `
  --site-values .\deploy\kubernetes\site-values.yaml `
  --require-no-sentinels
```

The guard validates the completed site contract for the three-control-plane API
load balancer, portal/broker L4 TLS pass-through, four unique per-gateway UDP
endpoints, local health withdrawal, forbidden shared UDP VIPs, and protected
application VIP/backend direct-denial evidence requirements. It now requires a
source/destination denial matrix, backend route-table proof, backend
host-firewall default-drop proof, load-balancer source-IP preservation,
packet-capture evidence, firewall-log correlation, and retained signed
no-bypass artifacts. It is still static local evidence; signed load-balancer,
BGP, router/switch ACL, CNI, packet, failover, and physical no-bypass evidence
remain mandatory.

### Rotate the tunnel-client CRL

Generate and approve the replacement CRL on the CA system, then copy only its
public PEM and the client-CA bundle to the secured release host. Set
`web.clientCrlSha256` in `site-values.yaml` to the new file digest and run:

```bash
bash rotate-tunnel-client-crl.sh \
  site-values.yaml \
  /secure-input/tunnel-client-crl.pem \
  /secure-input/tunnel-client-ca.pem

bash verify-broker-crl-rejection.sh \
  site-values.yaml \
  /secure-input/revoked-probe-cert.pem \
  /secure-input/revoked-probe-key.pem
```

The rotation helper verifies the CRL signature and lifetime, patches only the
CRL key in the existing TLS Secret, performs an atomic zero-unavailable web
rollout, and checks the mounted digest in every Ready replica. The second
helper connects to each replica directly and passes only when the commissioned
revoked test serial is rejected as certificate-verification error 23. Run a
valid-certificate positive probe separately after each rotation.

Export CRL health to the site's Prometheus node-exporter textfile directory
(or an equivalent monitored collector):

```bash
bash check-tunnel-client-crl.sh \
  /secure-input/tunnel-client-crl.pem \
  /secure-input/tunnel-client-ca.pem \
  /var/lib/node_exporter/textfile_collector/secure-transmission-crl.prom \
  604800
```

Alert when `secure_transmission_tunnel_client_crl_valid != 1`, when
`secure_transmission_tunnel_client_crl_seconds_until_expiry < 604800`, or when
CRL age exceeds the site's approved publication interval. Treat a failed
rollout, failed revoked-serial probe, or stale/expired CRL as a broker stop
condition.

## 11. Verify the release

```bash
kubectl -n secure-transmission-control get pods -o wide
kubectl -n secure-transmission-control rollout status deployment/secure-transmission-api
kubectl -n secure-transmission-control rollout status deployment/secure-transmission-web
kubectl -n secure-transmission-control get pdb,service,endpointslice,networkpolicy
kubectl -n secure-transmission-control get job secure-transmission-migration
validation/validate-cluster.sh
```

Expected baseline:

- three Ready API pods on three different hostnames and three zones;
- at least two Ready web pods on different hostnames and spread across zones;
- API PDB `minAvailable: 2`, web PDB `minAvailable: 1`;
- no Service with `externalIPs`;
- only `@sha256:` workload images and no image pulls;
- default-deny in both namespaces;
- no service-account token mounted into any project pod.

Check the portal certificate chain and Host/SNI behavior from an allowed
administration network. Check that a disallowed source CIDR and wrong hostname
are rejected. Check portal access without a client certificate, broker
rejection without one, broker success with a current commissioned certificate,
and certificate-verification error 23 for a revoked serial on every web
replica.

## 12. Acceptance and production promotion

Do not set any `sitePrerequisites` value in `site-values.yaml` to `true` until
the named commissioning evidence is attached to the site record. The Helm chart
fails rendering while any prerequisite remains false; this is intentional and
prevents a production-looking release from bypassing HA database, CA/CRL,
IdP/MFA, DNS/NTP, offline registry, CNI, load-balancer, and no-bypass evidence.

Remain at `deploymentStage: acceptance` until evidence exists for all of:

1. 300 concurrent authenticated tunnels with production-equivalent traffic,
   rekey cadence, application flow count, and latency/throughput thresholds.
2. Loss of any one gateway while 300 sessions reconnect within the approved
   objective and the surviving three stay within CPU, memory, NIC, strongSwan/IPsec XFRM, and
   firewall limits.
3. Loss of one API pod, one web pod, one control-workload node, and one
   control-plane/etcd member without loss of the documented service objective.
4. Firewall process death withdraws the gateway before a client can bypass
   default drop.
5. Signed policy expiry, bad signature, rollback, corrupt high-water state,
   control-plane outage, and removed tuple all fail closed.
6. Direct access to every protected application VIP fails from LAN, admin,
   pod, node, and non-tunnel client networks.
7. CNI restart, kube-proxy restart, node reboot, upgrade, rollback, and
   forced-pod-deletion tests never expose a gateway before firewall enforcement.
8. PostgreSQL, DNS/NTP, CA/CRL/OCSP, IdP/MFA, API load balancer, portal load
   balancer, and gateway load balancer each pass their own HA and restore tests.
9. CRL replacement rolls every web replica without downtime, revoked serials
   are rejected directly by every replica, and CRL expiry/age alerts fire.
9. A 24-72 hour soak shows no leak, queue growth, key-rotation failure, or
   connection bottleneck.

Store a signed evidence record and put its immutable identifier in
`acceptanceEvidenceId`. For production:

```yaml
deploymentStage: production
acceptanceEvidenceId: ACCEPTANCE-CHANGE-RECORD-2026-...
acceptanceEvidenceManifestSha256: REPLACE_WITH_VERIFIED_MANIFEST_SHA256
dataPlane:
  kubernetesManaged: false
  nodeResidentSystemdFirewallInstalled: true
```

The chart rejects production with the experimental DaemonSets, unresolved
sentinels, missing prerequisite acknowledgements, fewer than three API/two web
replicas, insufficient N+1 gateway capacity, mutable image tags, placeholder
acceptance evidence manifest hashes, or absent node-resident firewall
acknowledgement. The offline validators also reject production if
`acceptanceEvidenceManifestSha256` does not equal the SHA-256 of the provided
manifest file.

## Upgrade and rollback rules

- Build a new offline lock for every patch. Re-run image scanning, schema
  validation, server dry-run, migration rehearsal, N+1, and fail-closed tests.
- Upgrade one control plane at a time, then one control worker at a time. Honor
  PDBs; do not use `--disable-eviction` to force drains.
- Upgrade gateway nodes one at a time only after the load balancer withdraws
  the node and 300-session N+1 headroom is confirmed.
- Never restore an older firewall high-water state. Disaster recovery must
  issue a signed generation greater than every generation ever accepted by the
  recovered gateway identity.
- A Helm rollback cannot reverse a database migration safely by assumption.
  Use the migration's reviewed forward-fix/restore procedure.
- A stacked-etcd snapshot and PostgreSQL backup are useful only after a tested
  restore onto the commissioned topology.
