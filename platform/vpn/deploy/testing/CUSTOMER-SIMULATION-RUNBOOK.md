# Secure Transmission customer simulation and acceptance runbook

This runbook takes a test team from clean machines to an evidence-backed decision for a specific Secure Transmission release. It covers Windows, macOS and Linux endpoints, the control plane, gateway/firewall enforcement, device and user registration, air-gapped operations, HA and recovery. Run it on an isolated customer-equivalent lab. Keep the review workstation unchanged.

The current source contains acceptance-gated functionality. Native operating-system behavior, publisher signing, hardware attestation, production integrations and live HA are accepted only after the corresponding target tests pass. Missing engineering or prerequisites produce `BLOCKED`, and an observed failure produces `FAIL`. Neither is a pass. Use a functional scope first, then the full HA scope. Never describe a small functional topology as production HA.

| Workstream | Required inventory cases |
| --- | --- |
| Scope, machine/media preparation and installation | `PRE-*`, `INS-*` |
| Registry, users, devices, applications and controlled changes | `REG-*` |
| Portal, bulk onboarding, package delivery and live API error boundaries | `UI-*`, `API-*` |
| Target operating-system package and native enforcement | `WIN-*`, `MAC-*`, `LIN-*` |
| Authentication, certificates and access decisions | `AUTH-*`, `PKI-*`, `POL-*` |
| Packet path, bypass resistance and dependency failures | `NET-*`, `DEP-*`, `DB-*` |
| Customer-equivalent HA and load | `HA-*` |
| Recovery, updates, operations and release decision | `REC-*`, `OPS-*`, `REL-*` |

## 1 Approve the test scope and ownership

Record the release version, source revision, signed release-manifest digest, site ID, test-run ID and exact OS/architecture/hardware matrix. Use [machine-inventory.example.json](machine-inventory.example.json) and [results.template.json](results.template.json). Freeze the candidate for the run; a changed binary, configuration, dependency or trust bundle starts a new affected test run.

Assign a test lead plus platform, network, Windows, macOS, Linux, identity/PKI, database, application, security and operations owners. Name two separate privileged people for request/approval workflows. Obtain the lab's approved scope for reboots, service stops, network isolation, disk exhaustion, credential revocation, rollback and destructive recovery. Verify out-of-band console access before a containment test that may block remote administration.

Set numeric limits before load testing: aggregate throughput, p95 added latency, packet loss, CPU/memory/queue limits, reconnect objective, rekey interruption, recovery point objective (acceptable data loss) and recovery time objective (acceptable outage). The checked-in baseline requires 300 concurrent sessions, at least two protected applications and two flows per session, at least 60 minutes of traffic, a 24–72-hour soak, and policy application/revocation within 5 seconds. Customer-specific requirements may be stricter. An unresolved threshold prevents acceptance.

State which attacker privileges are in scope: ordinary user, local administrator/root, route/filter tampering, hostile driver/kernel, physical access and recovery-console access. Endpoint policy and upstream no-bypass routing must be assessed against that agreed threat model. Define approved bootstrap traffic and emergency recovery explicitly rather than assuming all network traffic must stop.

The [machine-readable inventory](test-cases.json) supplies stable test IDs. Run each endpoint case on every applicable machine in the approved matrix. Add representative network managers, physical adapters, TPM/firmware models and domain/workgroup or managed/unmanaged modes actually shipped. Windows final acceptance requires at least three representative target PCs. Include Intel and Apple Silicon Macs, and Linux x64/arm64 targets, when those architectures are in the delivered support scope. macOS and Linux support is limited to the builds, architectures and prerequisites that pass the target matrix. For full HA inventory use machine roles `control-plane`, `control-workload`, `gateway-firewall` and `endpoint`, with actual declared failure domains and physical-host IDs.

### Freeze the broad OS coverage plan

Read [OS-COMPATIBILITY-MATRIX.md](OS-COMPATIBILITY-MATRIX.md) before choosing images. The smaller inventory defaults to `coverageMode: subset` and proves only its named targets. OS coverage is separate from `scope: functional|full-ha`; a broad functional run still does not prove production HA.

For the requested broad campaign, copy [coverage-plan.broad.example.json](coverage-plan.broad.example.json) and [machine-inventory.broad-coverage.example.json](machine-inventory.broad-coverage.example.json) into the external run directory. The plan starts with 55 required rows: one approved Windows x64 profile, seven macOS release/architecture combinations and 47 Linux release/architecture/profile combinations. Keep the released [coverage-catalog.json](coverage-catalog.json) unchanged. The tools require every baseline ID with its original family, release family, architecture, profile and tier. A reduced three-row plan cannot claim completion of this campaign. Add deployed desktop/network variants, distinct hardware security profiles and newly commissioned families as extra unique rows.

Resolve each row's exact `osRelease`, supported hardware and exclusions. Resolve every assigned target's `coverageId`, `osFamily`, `osRelease`, `architecture` and `profile` to exactly the approved row. Freeze the exact installed build in `osVersion`, kernel/build in `kernelVersion`, original installation-image SHA-256 in `imageSha256`, `hardwareModel`, firmware and native dependency manifest. Use `runtimeProfile` and `runtimeVersion` for the actual runtime: bundled .NET/JavaFX for Windows, packaged Node/native helper for macOS, and actual Node plus pinned native-tool manifest for Linux. One Ubuntu, Mac or VM target cannot stand in for another release, distribution, architecture, profile or physical security device. Multiple machines may reference one row; every assigned machine must complete its applicable cases. Reimaging a machine requires a distinct target ID/inventory snapshot and new results for the new image.

Retain rows for unavailable hardware/images or missing engineering. They remain `NOT_RUN`/`BLOCKED` unless the test/security owners explicitly approve a narrowed campaign: set that row's `required` to `false` and add `disposition` with `result: "DEFERRED"` or `"EXCLUDED"`, reason, approver, `approvedAtUtc` and evidence entries containing relative `path` plus SHA-256. Record the exact missing capability or vendor hardware restriction. An optional row needs approval even when hardware is unavailable; deleting it is rejected. At least one required Windows, macOS and Linux row must remain. Extended Sonoma/Arch rows are required in the initial template until explicitly disposed. Approval of a deferral acknowledges untested scope; it does not establish compatibility or close a production gate.

The plan must bind the SHA-256 of this release's matrix document and catalog; both hashes are initialized in the template. Recalculate after a new signed release changes either file, then obtain new plan approval. Set the plan ID and its top-level `approval` (named approver, actual UTC time and hashed signed scope evidence) only after reviewing all requested rows. Freeze the approved plan before generating results. Changing it invalidates the report's exact plan hash and requires a new governed run or superseding record. The tooling checks the files and hashes; independent reviewers must authenticate approval signatures and judge whether the scoped claim meets the customer's request.

## 2 Build the lab and address plan

### Functional scope

Use a Linux build/administration host, a separate Linux gateway/firewall, disposable PostgreSQL, real or explicitly scoped acceptance IdP/CA services, two protected application backends, an administration host and at least one endpoint for each OS. VMs may host the server roles. TPM and Secure Enclave claims require appropriate target hardware; a virtual test does not establish physical-device behavior.

The documented two-Proxmox-host acceptance lane can exercise restart and functional integration. Its dependency-HA acknowledgements may remain false under the explicit acceptance settings. It does not establish survival of either physical host. The Compose lane installs API/web/PostgreSQL and is useful for administration and API exercises; it does not enable the production broker mTLS path or install the complete VPN product.

### Full HA scope

Provision at least three Kubernetes control planes, three control-workload workers and four dedicated gateway/firewall workers across three real failure domains. Add separately commissioned HA database, load balancers, IdP/MFA, CA/RA/revocation, DNS/time, logging and backup services. Distinct VM names on a shared host/storage/power/network path do not create independent failure domains. Document whether a gateway-node loss, a physical host loss and an entire zone loss are separate supported objectives.

| Example isolated network | Example addresses and purpose |
| --- | --- |
| Management `10.242.10.0/24` | Control planes `.11–.13`; workload workers `.21–.23`; gateway management `.31–.34`; admin portal VIP `.50`; Kubernetes API VIP `.51`; administration host `.100`. |
| Endpoint LAN `10.242.20.0/24` | Windows `.11–.13`; Macs `.21–.22`; Linux `.31–.32`; dedicated access front door `.50` if the site design uses it. |
| Gateway underlay `10.242.30.0/24` | Gateway endpoints `.11–.14`, each with its own immutable endpoint. A shared UDP gateway VIP is forbidden by the current contract. |
| Protected applications `10.242.40.0/24` | ERP VIP `.100` and backend `.200:8443`; second application VIP `.101` and backend `.201:8443`. |
| Dependencies `10.242.50.0/24` | Database VIP `.10`; IdP `.20`; CA/RA `.30`; DNS `.53/.54`; registry `.60`; approved local time/logging/backup addresses from the site plan. |
| Tunnel pools | Allocate nonoverlapping pools from `10.243.0.0/20`, one unique configured pool per gateway. |
| Kubernetes | Allocate nonoverlapping Pod and Service CIDRs, for example `10.244.0.0/16` and `10.245.0.0/16`, and reconcile them with the reviewed kubeadm/CNI configuration. |

These addresses are examples. Check for overlap with VPNs, corporate routes, hypervisors, CNI and storage networks before assigning them. Use an isolated DNS zone such as `st-lab.test`, not public DNS or `.local`. Resolve actual service names locally and issue certificates with matching exact SANs. Set clocks from redundant local time sources. Reserve an IPv6 lab prefix when IPv6 is in the supported scope; otherwise test that IPv6 is explicitly denied.

Create separate virtual switches/VLANs for the endpoint LAN and protected networks. Route protected VIPs through the commissioned gateway/firewall path only. Deny direct endpoint-to-VIP and endpoint-to-backend traffic at a network boundary independent of the client. Restrict management, database, metrics and VICI sockets to their named owners. Configure the load balancers to preserve the required source-IP identity and withdraw unhealthy endpoints. Retain the diagram, route/ACL exports and baseline captures as `PRE-006` evidence.

## 3 Prepare clean machines and offline inputs

1. Install approved OS images from authenticated media. Record installation media hashes, OS build, kernel/firmware, architecture, CPU/RAM/disk/NIC, virtual/physical placement, Secure Boot and hardware trust. Use unique hostnames and asset IDs. Snapshot the disposable lab before application installation, while retaining separate backups for recovery tests.
2. On Linux server/gateway nodes, stage the approved pinned containerd/Kubernetes/CNI packages and kernel XFRM/nftables/conntrack support. Use the reviewed cgroup/swap/MAC policy and local time/DNS settings in [the Kubernetes runbook](../kubernetes/README.md). Gateway hosts need strongSwan/VICI, Node and the node-resident firewall dependencies.
3. On Linux endpoints, stage Node 22 or newer, OpenSSL, a dedicated strongSwan daemon with `swanctl`/VICI, nftables, iproute2/XFRM, systemd and systemd-resolved. Follow the [distribution commissioning guide](../../client/linux/DISTRIBUTION-SUPPORT.md) for exact package/layout, resolver UID/stub, network ownership, firewall coexistence and read-only preflight. Shared strongSwan daemons are rejected before loaders can alter other profiles. Use the exact distribution/kernel versions selected for the matrix. The installer does not download missing packages. A distribution without the required resolver/native tools is blocked until its commissioned profile or an appropriate adapter and acceptance evidence exist.
4. On Windows endpoints, enable the supported TPM/Secure Boot configuration and retain inventory. Stage only the signed self-contained release and public trust/configuration. End users do not need a build SDK/JDK. Do not disable Smart App Control or other endpoint security to force a package to run.
5. On Mac endpoints, use the approved native helper/package for the target architecture and OS. Stage the required Apple signing/provisioning/entitlements and management/consent workflow. The Mac build runner needs Xcode/Swift tools; ordinary endpoints use built artifacts. Native VPN consent/provisioning, PF containment, keychain/secure-enclave behavior and offline package trust must be tested on the actual Mac.
6. Keep build toolchains on controlled build runners. Stage pinned npm/NuGet/Gradle inputs, .NET SDK 10.0.302, Java 25/JavaFX inputs, Windows packaging/signing tools and the Mac toolchain as applicable. Use lockfiles and verified mirrors. No build dependency should be fetched from a production node.
7. Create an external evidence store and protected input/transfer locations. Suggested Unix paths are `/approved-evidence/<run-id>`, `/secure-input` and `/secure-transfer`; use equivalent restricted Windows paths. Keep credentials, raw cookies, bootstrap authorizations and MFA enrollment records outside ordinary test evidence. Capture only redacted results for export.

Record `PRE-*` and platform prerequisites before continuing. If a required provider, entitlement, signing identity or trust service is unavailable, record the dependent tests as `BLOCKED` with the owner and required input. Testing a fail-closed rejection of missing prerequisites can pass its negative case while the positive production acceptance remains blocked.

Collect target inventory with existing native tools and retain the redacted output. On Linux record `/etc/os-release`, `uname -a`, `uname -m`, `node --version`, the actual strongSwan/nftables/iproute2/systemd/resolver package versions and plugin paths using the selected distribution's installed package-query tools. On macOS record `sw_vers`, `uname -a`, `uname -m`, the installed packaged Node's `--version`, signed helper/package versions and the approved hardware/firmware inventory. On Windows record `Get-ComputerInfo`'s OS/build/architecture fields, `Get-Tpm`, `Confirm-SecureBootUEFI`, and the installed signed package/runtime manifest; do not install Node, an SDK or a JDK on a Windows endpoint to fill inventory. Normalize native `x86_64`/AMD64 to `x64` and Apple/aarch64 to `arm64` only after confirming actual native process and hardware architecture. Hash authenticated original media before installation; a later OS version command cannot reconstruct its image digest.

Linux server/minimal rows require a commissioned local normal-user browser/console on the same endpoint for the current loopback OIDC callback. A browser on another machine, SSH port forwarding or an invented device-code flow is not a supported substitute. Mark a genuinely headless target `BLOCKED` until a supported authentication flow exists. Validate the systemd-resolved/native profile separately on every distribution; retain RHEL/derivative vendor-support restrictions and resolver ownership conflicts as blockers. Do not disable SELinux/AppArmor or a customer's existing firewall to convert a prerequisite failure into a pass. Unsupported vendor images/architectures, patched unsupported Macs, non-systemd/immutable Linux and containers/WSL require separate implementation and approval.

### Required external provider installation records

Complete [provider-setup-record.example.json](provider-setup-record.example.json) before installing dependent application workloads. The selected product/version and customer controls determine the actual installation commands. Attach each provider's executable offline installation/configuration, failover and restore runbook with hashes, target names, owner and protected credential references. This repository does not contain installers for those independent products. A missing product selection, artifact or runnable provider procedure is `BLOCKED`; the next application command cannot provision it implicitly.

| Service | Setup the named provider owner must complete | Readiness evidence before application testing |
| --- | --- | --- |
| PostgreSQL | Install the pinned supported major/version; create the application database and approved runtime/migration roles; configure verified TLS name/CA, pools, storage and backup/WAL retention. For full HA configure replication, leader/fencing and the actual VIP/LB. | TLS-verified connection with exact expected identity; migration permissions; healthy replication/backup; separate disposable test database. |
| IdP/MFA | Install the selected on-premises provider; register the public PKCE client, exact localhost callbacks, ID/access audiences, UUID subject mapping, MFA and explicit matching `auth_time`, security-epoch and required device claims. Configure internal discovery/JWKS and signer rollover. | A real token pair matches the server registry identity and client/server contracts; no endpoint needs public discovery/JWKS. |
| CA/RA and revocation | Install the approved issuer/enrollment/attestation verifier; commission issuer trust, key custody and device/public server profiles; publish current CRLs and internal OCSP where required. Provision separate gateway IKE/admission/broker identities. | Real CSR/key-binding/attestation decision and current signed certificate/revocation artifacts; wrong-device/expired/revoked tests can be executed. |
| DNS/time | Create the private forward/reverse records and application registry delegation; configure approved resolver/domain routes and redundant local NTP with alarms. | Names and SANs agree, time offset is within approved limits, and no public fallback is used. |
| CNI and load balancers | Install the approved pinned CNI and apply actual default-deny/allowed flows. Configure redundant API/application front doors, source-IP preservation and health withdrawal. Keep gateway endpoints distinct. | Behavioral NetworkPolicy and ACL probes; exact backend/source-IP observations; health withdrawal from every relevant network. |
| HexDNS/HexShield | Install each team's released provider using its own package/runbook; commission the schema/signers, source IDs, scope/epoch, bootstrap digest, TLS identity and reconciliation acknowledgement. | Signed snapshot/event contract tests plus actual application runtime readiness and revocation reconciliation. See [the integration contract pack](../../server/contracts/integrations/README.md). |
| Registry/mirrors | Install the selected internal package/image repository or preload the complete containerd stores; provision trust, RBAC and retention. | All locked artifacts available with authenticated digests and public egress disabled. |
| Monitoring/SIEM/WORM | Install collectors, metrics/dashboards, alert routing and immutable audit-chain anchoring; define retention and backpressure behavior. | Correlated test events/metrics, a verified off-box chain head and alert delivery. |
| Backup/recovery | Install the selected database/etcd/CA/DNS/config backup tooling and segregated recovery-key custody; commission fresh isolated recovery targets. | A scheduled encrypted backup and a previously demonstrated restore path, not merely an existing archive. |

The built-in demo IdP and local device CA are available only in the explicitly guarded disposable acceptance lane. In the Kubernetes two-host lane, commission all of these switches together: `deploymentStage: acceptance`, `acceptance.twoHostFunctionalDemo: true`, `scheduling.minimumFailureDomains: 2`, `api.runtimeEnvironment: development`, `acceptance.demoBootstrap.enabled: true`, `acceptance.demoBootstrap.deviceCertificateAuthority.enabled: true` and `allowUnattestedDemoIssuance: true` in that nested CA section. Supply a unique test CA/HMAC through the existing API Secret, the approved device-CA key ID, exact endpoint LAN CIDR, both actually used localhost callback URIs, and the pre-created verified generic Windows release PVC required by `acceptance.demoBootstrap.clientRelease.existingClaim`. These fixtures are optional functional-test choices; full HA keeps the two-host/demo switches off and uses the real providers. Do not mark CA/IdP/DNS/database HA readiness true for a single-instance fixture. The chart intentionally rejects partial or production combinations.

## 4 Produce authenticate and import the release

On the controlled build runners, execute the locked source checks for the candidate. The server's ordinary test suite may skip database tests, so the real PostgreSQL gate is separate. The following commands install dependencies only on the build runner where they are already staged or mirrored:

```sh
npm --prefix server ci --offline --ignore-scripts
npm --prefix server run check
npm --prefix web test
npm --prefix gateway-agent run check
npm --prefix firewall-reconciler run check
npm --prefix support-assistant test
```

Use the approved dependency lifecycle policy if a locked package genuinely requires a lifecycle script; do not loosen it implicitly. Run the native Windows build/test procedure in [client/windows/README.md](../../client/windows/README.md), Java UI tests/package procedure in [client/windows-java/README.md](../../client/windows-java/README.md), and the Mac/Linux build and adapter checks supplied with those platforms. A mocked command-runner test is source-level evidence and does not replace native OS execution.

Build prebuilt server images, signed platform client packages and the complete Kubernetes lock bundle. The Compose builder exports API/web/PostgreSQL images only. Include every Kubernetes control-plane/etcd/CoreDNS/pause/CNI image, chart, schema/tool archive, approved OS package and optional image actually enabled. Keep release/policy/backup/device signing keys separate. Produce SBOM, provenance, license/support and dated vulnerability disposition for the exact bytes.

Before extracting or running a bundle script at the receiving site, use already trusted tools and the separately provisioned public key to authenticate its transport checksum/archive. The Compose transport verification is:

```sh
openssl pkeyutl -verify -rawin -pubin \
  -inkey /etc/secure-transmission/trust/release-signing-public.pem \
  -in secure-transmission-1.0.0.tar.gz.sha256 \
  -sigfile secure-transmission-1.0.0.tar.gz.sha256.sig
sha256sum --strict --check secure-transmission-1.0.0.tar.gz.sha256
```

Apply the analogous authenticated lock/archive ceremony to the Kubernetes bundle. `verify-bundle.sh` checks hashes/structure, not release signatures. Reverify after each media copy and record sender, recipient, media serial, hashes and signer. Extract into a new empty version directory as the deployment account. For the Compose archive remove its one wrapper directory so `compose.yaml` is directly under `/opt/secure-transmission/releases/<version>`.

Execute `INS-002`/`INS-003` using disposable altered copies, including a missing image, final lock row without newline, malformed digest, wrong signer and symlink/path escape. Expected result is rejection before activation; retain the first relevant error and the unchanged active release hash.

## 5 Install the control plane and gateways

### Functional control-plane installation

Follow [the forward deployment manual](../FORWARD-DEPLOYMENT-MANUAL.md) to create the deployment account/UID/GID, protected directories, TLS/trust, approved site configuration and candidate environment. Use an authenticated release and complete all placeholders. Run from that release as the commissioned account:

```sh
CANDIDATE_ENV=/etc/secure-transmission/candidates/1.0.0.env
scripts/operations/generate-secrets.sh --env-file "$CANDIDATE_ENV"
scripts/operations/install.sh --env-file "$CANDIDATE_ENV" \
  --image-archive deploy/release/images.tar \
  --trusted-public-key /etc/secure-transmission/trust/release-signing-public.pem \
  --connect-address 127.0.0.1
```

Use the actual commissioned bind address when loopback is not reachable. The successful activation writes canonical `production.env`; do not manually overwrite the active file. Configure the intended acceptance topology's broker/enrollment/IdP/CA listeners separately. Plain Compose success is insufficient for native VPN tests.

### Kubernetes and node-resident installation

Follow [the full offline sequence](../AIR-GAPPED-INSTALLATION.md#install-the-intended-production-platform) and [the detailed Kubernetes runbook](../kubernetes/README.md). Maintain this order:

1. Provision local DNS/time and the redundant Kubernetes API/application front doors; keep gateway services and gateway kubelet stopped until their firewall baseline is installed.
2. Authenticate the complete bundle. On every node that can schedule workloads, import locked images into the Kubernetes containerd namespace before kubeadm:

   ```sh
   sudo deploy/kubernetes/offline/import-images.sh /media/BUNDLE /media/BUNDLE/artifacts.lock.tsv
   sudo ctr -n k8s.io images list
   ```

3. On all gateway workers install/verify the node-resident default-drop firewall and strongSwan/gateway systemd ordering from [step 6](../kubernetes/README.md#6-install-the-preferred-node-resident-firewall-gate). Provision unique gateway ID, admission/broker certificates, policy/ACK keys, durable high-water state, tunnel pool/interface and endpoint. Inspect the empty policy result before starting strongSwan. Never share a gateway ID or private key across nodes.
4. Render/validate the kubeadm templates; bootstrap three control planes and join workers with short-lived per-node join material. Install the approved local CNI, label/taint roles/zones, and apply `bootstrap/namespaces-and-default-deny.yaml` before Helm hooks. Use `deploy/kubernetes/validation/validate-cluster.sh` and verify CNI policy behavior by actual traffic.
5. Create the existing Secrets/PVCs under the protected customer procedure. Configure HA PostgreSQL with verified TLS server name/CA, real IdP/JWKS, CA/RA/revocation, policy signing/trust and HexDNS/HexShield integration. Keep optional support disabled unless its trusted caller boundary is accepted.
6. Complete the stage-appropriate site values, external-access contract and acceptance manifest. Use an explicit acceptance stage for unfinished testing. Production promotion requires the independently approved dossier; never fabricate an accepted manifest just to install a functional lab.
7. Validate/render/server-dry-run with the pinned local tools. The current offline Helm tool layout is `linux-amd64/helm`; another architecture needs a reviewed tool package/installer change. Then run:

   ```sh
   deploy/kubernetes/offline/install-chart.sh \
     /media/BUNDLE /secure/site-values.yaml \
     /evidence/manifest.json /secure/external-access-commissioning.site.json
   ```

8. Confirm the migration Job completed, API/web replicas are Ready, public sockets have the intended ACLs, and all images resolve to locked digests. Check liveness separately from readiness. Correlate the first admin/device/gateway events in audit/SIEM before permitting client traffic.

Retain rendered values/manifests with secrets redacted, package/signature/import logs, node roles/placement, DNS/time checks and firewall/XFRM baselines. Record `INS-*` and topology tests.

## 6 Bootstrap administrators and gateway identities

For Compose, use `scripts/operations/bootstrap-admin.sh` exactly as specified in the forward manual, with a protected password file and MFA output directory. For Kubernetes, after migrations and before the first portal sign-in, execute the actual CLI in one running API pod. Precommission a private persistent delivery volume mounted writable at `/secure-output`, owned by the API execution UID with mode 0700 and trusted ancestry. Its contents must remain recoverable if a pod disappears. The chart does not invent this volume; its protected mount and ownership are a platform-provider prerequisite. The API image uses `/app/dist/cli/bootstrap.js`:

```sh
set -euo pipefail
umask 077
API_POD=$(kubectl -n secure-transmission-control get pod \
  -l app.kubernetes.io/component=api --field-selector=status.phase=Running \
  -o jsonpath='{.items[0].metadata.name}')
test -n "$API_POD"
BOOTSTRAP_DIR=/secure-output/st-first-admin-lab-001
kubectl -n secure-transmission-control exec "$API_POD" -- test -d /secure-output
kubectl -n secure-transmission-control exec "$API_POD" -- \
  sh -c 'umask 077; mkdir "$1"' sh "$BOOTSTRAP_DIR"
kubectl -n secure-transmission-control exec -i "$API_POD" -- \
  sh -c 'umask 077; cat >"$1"' sh "$BOOTSTRAP_DIR/password" </secure-input/admin.password
kubectl -n secure-transmission-control exec "$API_POD" -- \
  node /app/dist/cli/bootstrap.js admin \
  --username st-admin-01 --display-name 'Test Administrator 01' \
  --password-file "$BOOTSTRAP_DIR/password" \
  --mfa-enrollment-output-file "$BOOTSTRAP_DIR/mfa.json"
kubectl -n secure-transmission-control exec "$API_POD" -- \
  cat "$BOOTSTRAP_DIR/mfa.json" >/secure-input/st-first-admin-mfa.json
chmod 0600 /secure-input/st-first-admin-mfa.json
kubectl -n secure-transmission-control exec "$API_POD" -- \
  rm -f "$BOOTSTRAP_DIR/password" "$BOOTSTRAP_DIR/mfa.json"
kubectl -n secure-transmission-control exec "$API_POD" -- rmdir "$BOOTSTRAP_DIR"
```

Use a unique strong password from the approved secret process and a new delivery subdirectory for each actual operation. The CLI reserves a private new MFA file before mutation and syncs its complete contents inside the transaction before commit. If writing or syncing fails, the transaction must roll back. If commit acknowledgement is uncertain, it preserves the private enrollment record and reports `BOOTSTRAP_RESULT_UNCERTAIN`: stop, inspect database/audit state and recover that record before retrying or cleaning up. Do not run the cleanup commands after a failed bootstrap. A protected private child of a sticky temporary directory is supported for a scoped functional exercise, but ephemeral pod storage does not prove recovery after pod loss.

Enroll TOTP from the protected copied file on a controlled screen, perform a real sign-in, then seal/destroy the one-time enrollment file according to recovery policy. The initial bootstrap must fail on repetition. Create a second named administrator/approver through the authenticated portal; a requester cannot approve their own change.

Create a unique gateway token bound to each gateway's **broker client certificate** SHA-256 thumbprint, not its admission/IKE server certificate. The first bootstrap command is:

```sh
GW_ID=st-gw01
GW_THUMBPRINT=$(openssl x509 -in /secure-transfer/st-gw01-broker-client.pem \
  -outform DER | sha256sum | awk '{print $1}')
kubectl -n secure-transmission-control exec "$API_POD" -- \
  node /app/dist/cli/bootstrap.js gateway-token \
  --name "$GW_ID broker" --expires-in-days 30 \
  --gateway-id "$GW_ID" --certificate-thumbprint-sha256 "$GW_THUMBPRINT" \
  --output-file /tmp/st-gw01-token.json
```

Transfer the output through protected files, deliver only to the named gateway and retain token-free metadata. Follow [the token custody procedure](../../Docs/OPERATIONS.md#ref-operations-48-two-node-proxmox-ha-hexdns-vpn-deployment-135-bootstrap-the-first-named-administrator-and-gateway-tokens) to remove the one-use transfer material. Repeat for all four gateways. Replace/rotate through the fresh-MFA audited service-token workflow after bootstrap.

## 7 Register users devices applications and policy

Perform the happy path in the administrator portal first. Record returned resource IDs/versions and correlation IDs. Repeat the negative cases through direct API calls to verify the UI is not an enforcement boundary.

### Authenticate the operator API session

On the secured administration host, prepare a mode-0600 `/secure-input/admin-login.json` with the current username, password and fresh `mfa_code`, using the closed [login schema](../../server/src/schemas.ts). Do not put passwords or OTPs in command-line arguments or ordinary captures. With the approved CA:

```sh
umask 077
ADMIN_ORIGIN=https://admin.st-lab.test
curl --silent --show-error --fail-with-body \
  --cacert /secure/site-ca.pem --cookie-jar /secure-input/admin.cookies \
  --header 'Content-Type: application/json' \
  --data-binary @/secure-input/admin-login.json \
  "$ADMIN_ORIGIN/api/v1/auth/login" >/secure-input/admin-session.json
jq -er '.csrf_token' /secure-input/admin-session.json >/secure-input/admin.csrf
```

Use the session cookie, exact `Origin` and returned CSRF token for mutation requests. These protected files contain credentials and do not belong in exported test evidence. A convenient Bash function on that same secured host is:

```sh
api_write() {
  method=$1
  endpoint=$2
  body_file=$3
  curl --silent --show-error --fail-with-body \
    --cacert /secure/site-ca.pem --cookie /secure-input/admin.cookies \
    --request "$method" --header "Origin: $ADMIN_ORIGIN" \
    --header 'Content-Type: application/json' \
    --header "X-CSRF-Token: $(cat /secure-input/admin.csrf)" \
    --data-binary "@$body_file" "$ADMIN_ORIGIN/api/v1/$endpoint"
}
```

Refresh MFA when a privileged operation reports freshness failure. Use a separate cookie/CSRF file set for the independent approver. Preserve HTTP status/error code and audit IDs, while excluding cookies and enrollment secrets from retained evidence.

### Users and devices

1. Copy [identity.json](examples/identity.json) into protected test input, resolve it, and register `tester.allowed`; create `tester.denied`, a disabled user, and least-privileged administrators separately. For real OIDC, map the provider subject to the returned registry UUID and configure the approved audiences, security-epoch/device/MFA claims. The server requires explicit matching `auth_time` in both ID and access tokens. Local password/TOTP identities are a distinct acceptance fixture.

   ```sh
   api_write POST identities /secure-input/identity.json >/secure-input/identity-result.json
   ```

2. Copy [device.json](examples/device.json) for each target. Set unique actual asset ID/hostname/serial/owner, platform and network inventory, with posture initially `unknown`. The schema currently requires certificate fields during inventory creation. Record a unique provisional hexadecimal serial and approved bounded times as inventory metadata; this does not issue a certificate or make the endpoint trusted. Actual enrollment must replace/bind it through the certificate lifecycle. Do not mark a device compliant by editing inventory solely to make a production test pass.

   ```sh
   api_write POST devices /secure-input/device.json >/secure-input/device-result.json
   ```

3. Record each returned device UUID and map it to exactly one target configuration. Attempt duplicate assets, mismatched owners and invalid/unknown schema fields. Prove that mere device inventory cannot redeem a tunnel assertion without actual certificate-bound trust.

4. Complete physical custody, supported-platform/package, key/CA enrollment and native protection review under the approved lab policy. A named privileged operator then records the posture decision through PATCH `/devices/<UUID>` with the current `expected_version` and `posture_state: "compliant"`. Retain the approval, review measurements and audit ID. Enrollment and telemetry do not automatically promote an `unknown` device. Do not mark a production device compliant merely to bypass missing attestation or containment; keep those release gates blocked. In the explicitly approved software-key functional lane, record that limited posture disposition separately before catalogue/connection tests.

### Applications and independent approvals

Create ERP from [application.json](examples/application.json); create a second app with a different FQDN/VIP/backend tuple. Applications must start `draft`:

```sh
api_write POST applications /secure-input/application.json >/secure-input/application-result.json
```

Configure actual backend TLS, health and network enforcement. Progress one state at a time using the current `expected_version`: `draft` → `security_review` → `network_review` → `approved` → `published`. Fetch the resource after each mutation. Wrong role, stale version or skipped lifecycle state must fail. Create the initial [policy](examples/policy.json) while the application is in a draft/review state, using returned user/device/app UUIDs and the actual commissioned source zone; review selector semantics explicitly.

Publication and changes to already published/suspended applications or associated policy require a specific independent approval. Use [change-request.json](examples/change-request.json), replacing the proposed patch's `expected_version` with the actual current version. Its external approval ID/hash/window must be real lab approval evidence. POST `/change-requests`, then transition the requester-owned draft to `submitted`. A different named approver with fresh MFA transitions it to `approved`. Finally PATCH the application with the **exact** approved patch plus `change_request_id`. For example, when the current application version is 4:

```json
{"expected_version":4,"status":"published","change_request_id":"THE_APPROVED_CHANGE_UUID"}
```

The change record's `proposed_change` excludes `change_request_id` and must otherwise match exactly. Retain status/version/audit responses. Repeat with self-approval, stale version, expired window, changed fields and approval replay; each must be rejected. Use the same controlled process for grant/removal changes after publication.

## 8 Install enroll and exercise each endpoint

### Common enrollment and portable client flow

Authenticate each platform package and install its public trust/configuration on the target. Resolve the [Linux configuration example](../../client/portable/config/client.example.json) or [macOS configuration example](../../client/portable/config/client.macos.example.json); keep the canonical platform configuration and native bootstrap plans root-controlled. Values must name the actual registered device UUID, trusted enrollment/broker/IdP endpoints, exact gateway inventory, protected app endpoints, DNS and supported cryptographic profile. The protected-path validator rejects symbolic-link ancestors: macOS must use `/private/etc/secure-transmission/...` trust/config paths and `/private/var/db/secure-transmission/client` state, rather than the `/etc` and `/var` aliases. Remove Linux-only native UID/VICI settings and Linux TLS lookup overrides from a Mac configuration; commission actual macOS DNS/host resolution.

| Target | `NODE` | `CLIENT` | `CONFIG` |
| --- | --- | --- | --- |
| Linux | `/usr/bin/node` | `/opt/secure-transmission-client/client/portable/bin/secure-transmission.mjs` | `/etc/secure-transmission/client.json` |
| macOS | `/Library/Application Support/SecureTransmission/runtime/node` | `/Library/Application Support/SecureTransmission/client/portable/bin/secure-transmission.mjs` | `/private/etc/secure-transmission/client.json` |

Set those three shell variables to the applicable literal paths after installing the authenticated package, and quote them in every command. The Mac package supplies its own Node runtime and does not require a system-wide Node installation.

For each Unix target, the portable CLI is:

```sh
sudo "$NODE" "$CLIENT" --config "$CONFIG" doctor
sudo "$NODE" "$CLIENT" --config "$CONFIG" prepare-enrollment
```

The second command creates the pending public CSR/evidence request according to the platform provider. Obtain real attestation from the commissioned RA when required. The existing server-side operator ceremony for a registered device creates a short-lived bootstrap file:

```sh
node /app/dist/cli/device-bootstrap.js \
  --device-id THE_REGISTERED_DEVICE_UUID \
  --output-file /secure-output/device.bootstrap \
  --approver 'Test enrollment approver' --change-id LAB-ENROLL-001 \
  --lifetime-seconds 300
```

Precommission `/secure-output` as an existing private mode-0700 writable delivery volume owned by the API execution UID; keep its ancestry trusted and non-writable by other users. The CLI rejects a direct `/tmp/device.bootstrap` output. Run it inside the approved API/migration environment with its normal protected database/HMAC configuration, transfer the output privately to the named device and remove temporary copies. It audits the authorization; it does not print the bearer to stdout. In Kubernetes use the approved private volume and `kubectl exec`/protected file transfer; do not assume an arbitrary `/secure-output` directory exists inside the image, and do not copy a real HMAC secret to an endpoint. Create a fresh authorization per device. When a validated CA response has already been cached, retrying the same enrollment resumes its local installation without another bootstrap POST. If transport was lost before receipt and the CA may have consumed enrollment, retain the pending CSR/key and record `BLOCKED` for governed CA recovery; do not blindly replay or replace the bootstrap.

On the named target:

```sh
sudo "$NODE" "$CLIENT" --config "$CONFIG" \
  enroll --bootstrap-file /secure/device.bootstrap
sudo "$NODE" "$CLIENT" --config "$CONFIG" catalog
sudo "$NODE" "$CLIENT" --config "$CONFIG" \
  connect --application-id THE_ALLOWED_APPLICATION_UUID
```

Supply `--attestation-file /secure/attestation.json` to enrollment when the approved provider returns the real evidence expected by the client/RA contract. A file containing a claimed success flag cannot replace that verifier's signature/trust. `catalog`/`connect` initiate the interactive browser PKCE flow as required. `connect` remains running to monitor the connection; it must not persist user tokens. Capture its redacted output and the matching broker/admission/audit records.

In a second secured session, inspect `status`. Use `disconnect` to close the connection while retaining the platform's protective baseline. Exercise `renew` through the current-device mTLS lifecycle and `revoke --reason tester_revocation` on a disposable enrollment. Revocation is permanent for that credential; use a newly authorized enrollment for subsequent happy-path tests. Verify the private key was never transferred or included in ordinary diagnostics.

If an owning process crashes and leaves `CLIENT_BUSY`, preserve its redacted state/journal and run `sudo "$NODE" "$CLIENT" --config "$CONFIG" recover` from the approved root console. It must refuse a live owner, close native grants first for a verified dead owner, and remove only that verified operation's empty lock. Missing/corrupt ownership metadata returns `CLIENT_LOCK_UNVERIFIED` and requires governed operator recovery; do not delete locks blindly. `recover` does not authenticate or reconnect automatically. Execute `REC-007` on both Unix platforms.

An explicit `acceptanceMode` may allow scoped software-key/native experiments. It must be recorded as such. The new Unix command path runs as root for privileged native operations, prints an authorization URL, and the tester opens it in the ordinary desktop user's browser on the same endpoint. Do not launch the browser as root. Production mode must reject missing hardware trust, native enforcement acceptance or unsupported capabilities. Passing a classical tunnel test does not prove strict PQC, per-executable isolation or remote hardware attestation.

### Windows

Use the publisher-signed self-contained MSI/release manifest from the approved Windows build pipeline; follow [the installer requirements](../../client/windows/installer/README.md). Run the intended elevated per-machine installer, keep the JavaFX UI unprivileged, provision only public trust, and confirm the LocalSystem service/config ACLs before sign-in. Do not use demo PFX distribution for production enrollment.

Follow [the Windows client guide](../../client/windows/README.md) for the actual release build's startup/configuration and target evidence commands. Record installer publisher/hash, installed executable inventory, local-machine certificate thumbprint, TPM key lifecycle, WFP provider/sublayer/filter readback, protected DNS and IKEv2 state. Execute `WIN-*` and the common auth/PKI/policy/network cases on at least three representative machines. The real attestation provider and early-boot/BFE-down containment are separate production gates; an unavailable provider must fail closed.

Test standard user, local administrator, console/RDP switch, logoff/reconnect, concurrent IPC, certificate selection, service kill, BFE/filter loss, sleep/resume, Wi-Fi/Ethernet changes and actual signed install/update/repair/rollback/uninstall. The current production requirements are not satisfied by successful UI launch or an unsigned local validation package.

### Linux

Use the reviewed Linux adapter package and exact systemd/native prerequisites in [client/linux](../../client/linux/README.md). After authenticating source/package and creating a root-owned reviewed bootstrap plan, the installer command is:

```sh
sudo bash client/linux/install.sh --source-root "$PWD" \
  --bootstrap-plan /secure/linux-bootstrap.json --config /secure/client.json
```

The installed CLI is `/opt/secure-transmission-client/client/portable/bin/secure-transmission.mjs` and the common config is `/etc/secure-transmission/client.json`. Inspect `secure-transmission-client-baseline.service` and `secure-transmission-client.service` before allowing user connection. The adapter requires fixed executable paths for strongSwan/VICI, nftables, XFRM/iproute2 and systemd-resolved. Its IPv4 transport lane explicitly denies unsupported IPv6. Commission the actual desktop and resolver numeric UIDs; the example UID values must not be guessed. Run `doctor` first and stop on missing prerequisites.

Commission actual local CRL caches/publication or reachable internal OCSP and the required strongSwan revocation plugins/control permits before IKE testing. The native profile requires strict gateway revocation checking. A valid CA file alone cannot satisfy a missing or expired revocation response, and relaxing revocation to make the tunnel connect is not an accepted fix.

The portable CLI runs with root authority for native changes; the browser must run as the commissioned desktop user. Use the reviewed browser launcher or open the printed authorization URL in that user's browser on the same target. For example:

```sh
CLIENT=/opt/secure-transmission-client/client/portable/bin/secure-transmission.mjs
sudo /usr/bin/node "$CLIENT" --config /etc/secure-transmission/client.json doctor
sudo /usr/bin/node "$CLIENT" --config /etc/secure-transmission/client.json \
  connect --application-id THE_ALLOWED_APPLICATION_UUID
```

Retain `systemctl` status/journal for those units, `nft list ruleset`, the commissioned `swanctl --list-sas --ike secure-transmission-client --uri unix:///run/charon/charon.vici`, `ip -j xfrm state`, `ip -j xfrm policy`, interface/routes and `resolvectl status`, with secret fields redacted. Verify that only exact granted tuples are permitted, native grants expire after process loss, and a clean disconnect retains the protective baseline. Test coexistence with the distribution's network manager and unrelated firewall/resolver policy. File keys are an explicit functional acceptance lane; production hardware attestation and per-executable isolation must not be inferred.

### macOS

On the approved Mac build/signing runner, use the native scripts in [client/macos](../../client/macos/README.md):

```sh
export RELEASE_VERSION=0.1.0
export RELEASE_BUILD_NUMBER=1
export CODE_SIGN_IDENTITY='Developer ID Application: Approved Publisher (TEAMID)'
bash client/macos/scripts/build-native.sh /secure-build/macos-0.1.0
export INSTALLER_SIGN_IDENTITY='Developer ID Installer: Approved Publisher (TEAMID)'
export NODE_BINARY=/approved-tools/node
bash client/macos/scripts/build-package.sh /secure-build/macos-0.1.0
```

Supply the approved `CODE_SIGN_IDENTITY`, `INSTALLER_SIGN_IDENTITY`, Apple entitlements/provisioning and any required notarization/MDM inputs through the signing process. Authenticate the resulting package on target before installation. The native helper uses macOS keychain/Security and certificate IKEv2 through NetworkExtension; missing entitlement or OS consent/provisioning must produce a controlled failure. The root/launchd acceptance path uses a nonexportable System-keychain RSA identity, not a remotely attested Secure Enclave key. Production hardware-backed enrollment needs a separately commissioned user-context/MDM identity agent and real attestation. Commission positive on-premises revocation checking, including OCSP where required by the target trust APIs; local CA acceptance-mode success cannot prove production revocation. Do not treat a local self-signature as production publisher acceptance.

The native IKEv2 stack evaluates gateway trust through macOS system trust, independently of the HTTPS helper's pinned CA file. Provision the approved public gateway CA through the MDM/System-keychain trust ceremony and retain the exact trust evidence. Merely setting `caPath` for URLSession does not establish IKE gateway trust. `tunnelInterface: "auto"` discovers one actual `utunN` only after the exact native gateway and route checks; an explicit interface pin is also supported. Retain the selected interface in the target evidence. Verify that application and protected-DNS routes use that exact interface while broker, IdP, enrollment and gateway-admission control traffic remain outside it; a route mismatch must fail readiness. Interface churn closes the active attempt; a new attempt must rediscover/reverify it rather than broadening permission to all interfaces.

`build-package.sh` consumes the native application from the same output directory used by `build-native.sh`. The native helper is universal, but its bundled Node binary must match each shipped target architecture. Complete publisher notarization/stapling before importing the final signed hashes into the air gap. After independent media verification on the isolated Mac:

```sh
pkgutil --check-signature /approved-media/SecureTransmission-0.1.0.pkg
sudo installer -pkg /approved-media/SecureTransmission-0.1.0.pkg -target /
```

Commission the documented PF anchor through the network/security administrator. The required anchor ordering includes `anchor "secure-transmission" quick` and its load entry at the intended first filtering boundary; inspect compatibility with existing PF policy. The installer must not silently replace the customer's entire PF ruleset. Confirm its own initial deny policy before the portable connection flow and complete the commissioned launchd startup described below. Retain helper signature/entitlement/profile evidence, keychain identity references, VPN status, PF rule/state readback and captures from an independent machine.

The package stages a deny-only anchor and a launchd plist but does not rewrite the host PF policy or start an uncommissioned client. Syntax-check the approved PF configuration with `sudo pfctl -nf /private/etc/pf.conf`, then load/enable it through the site's reviewed PF change procedure. Verify the quick anchor is the first filtering boundary and the native helper path/configuration are root-controlled. Use the bundled runtime and installed source:

```sh
NODE='/Library/Application Support/SecureTransmission/runtime/node'
CLIENT='/Library/Application Support/SecureTransmission/client/portable/bin/secure-transmission.mjs'
sudo "$NODE" "$CLIENT" --config /private/etc/secure-transmission/client.json doctor
```

Complete enrollment and the first native VPN authorization at the console. After the commissioned deny baseline is active, enable/read back the watchdog:

```sh
sudo launchctl bootstrap system /Library/LaunchDaemons/com.hexmon.securetransmission.watch.plist
sudo launchctl print system/com.hexmon.securetransmission.watch
sudo pfctl -a secure-transmission -sr
```

Exercise cold boot, user switching, helper/launchd failure, PF disable/reload, sleep/wake, adapter changes, tunnel loss, supported Intel/Apple Silicon builds and signed update/removal. macOS does not inherit an iOS Always-On assurance simply by configuring IKEv2. A containment gap, missing remote attestation or unavailable per-process enforcement remains a production blocker even if the functional tunnel succeeds.

## 9 Execute the common security and packet path matrix

Before connecting, start packet capture at the endpoint uplink and protected-side observation point. Use the site's approved capture tool/interface and rotate files to bounded storage. Define a harmless test request and unique correlation ID per attempt. Every successful request must appear at the backend with the expected tunnel source/path; every denied attempt needs both endpoint result and independent network evidence. A timeout caused by an unavailable backend is not proof of firewall denial, so keep a known-good authorized path as a control.

For every platform execute `AUTH-*`, `PKI-*`, `POL-*` and `NET-*` from [the inventory](test-cases.json). Cover:

- Allowed user/device/app, denied user, unapproved device, noncompliant/unknown posture, stale MFA, disabled identity, source-zone and time/day conditions.
- Exact catalogue/assertion/application/gateway/device/certificate/nonce/tunnel binding; duplicate/racing redemption; one-use admission evidence; unknown/unhealthy gateway and capacity denial.
- Direct VIP and backend attempts before, during and after the tunnel; extra ports/protocols/destinations; IP literals/aliases; local process scope; IPv4/IPv6; alternate DNS and DoH/DoT/DoQ/QUIC.
- Classical negotiated IKE/ESP proposals, actual encrypted packet path, NAT-T, MTU/fragmentation, long payloads, timer rekey, lease expiry, disconnect and fresh reconnect.
- Revocation/removal during established flows, process/service crash, stale/missing policy or ACK, invalid clocks, filter/route tamper, suspend/resume and adapter churn.

For grant removal, establish both applications first. Remove only ERP through a separately approved policy change while sending traffic on both apps. ERP's new and established disallowed flows must stop within 5 seconds and the second allowed app must remain available. Repeat device/certificate revocation and verify every affected session terminates. Correlate administrator change, broker decision, signed policy generation, firewall ACK, kernel/conntrack/SA state, client event and application capture.

For assertions, submit a valid copy once, then replay and substitute one binding at a time. Prove rejection before reusing the legitimate flow. Do not copy bearer assertions into exported issue text. Concurrent redemption/revocation races require a real database. Preserve database-side counts and audit/event ordering.

Test malformed JSON/CSR, oversized body, unknown fields, invalid timestamps, unsupported content types, rate limits, path/command injection and permission boundaries on the actual listeners. Expected public errors are bounded and redacted, with correct status. Verify no request can inject native command text or turn a nonprivileged input into a root/native configuration change.

## 10 Run database load HA and failure tests

Run the PostgreSQL gate on a disposable real database with `TEST_DATABASE_URL` supplied securely. These tests apply migrations and create fixtures. They are not a production-database probe:

```sh
node scripts/assurance/run-server-postgres-integration-gate.mjs \
  --include-capacity --target-sessions=300 --minimum-sessions=300 \
  --output=/approved-evidence/RUN_ID/server-postgres-integration.json
```

Require all selected files to execute with zero unintended skipped/failed/cancelled tests. The current fixture supports at most 507 sessions. This proves store-level execution, not network tunnel throughput; run the packet/load exercises separately.

For full HA, build 300 real authorized sessions across four gateways, using uniquely registered device identities and the approved realistic workload. Test ordinary users on real endpoints and use an explicitly reviewed load harness for scale. Do not count 300 HTTP requests, in-memory session objects or duplicate aliases for one machine as 300 validated endpoint tunnels. Use at least two apps and two flows/session, record baseline throughput/p95 latency/loss/resource use, and run at least 60 minutes before applying failures.

Execute the `HA-*` cases one fault at a time first, restore and verify the baseline, then run approved compound/zone scenarios. Typical actual lab operations include:

```sh
kubectl -n secure-transmission-control get pods -o wide
kubectl -n secure-transmission-control delete pod THE_SELECTED_API_POD
ssh st-gw01 sudo systemctl stop secure-transmission-gateway-agent.service
```

Use only selected disposable targets with approved out-of-band recovery. A process stop, a VM power-off, a physical-host loss and a network partition are different tests; record which was injected. The network/platform owner uses the hypervisor/switch/vendor procedure for physical or zone faults rather than a guessed generic command. Capture the exact command/action, start/end time, surviving placement, endpoint withdrawal and reconnect measurements.

Lose one gateway under load. Its endpoint must withdraw before use, clients must obtain fresh authorization for another exact gateway, and the three remaining gateways must recover 300 sessions within the approved reconnect objective without bypass. Trigger rekey, remove a grant and revoke a certificate during load. Measure policy/revocation latency at the actual packet path, not only the API response.

Then test API pod/workload node/control-plane failure, database primary and LB failover, IdP/CA/DNS/time/logging dependency failure, asymmetric partition and approved failure-domain loss. Verify quorum/fencing and prevent split-brain authorization. External services need their own HA/restore reports; multiple application pods cannot prove external HA.

Perform the approved 24–72-hour soak with continuous direct-path denial probes, periodic rekey/revocation/reconnect and bounded metric/log collection. Record leaks, stale grants, CPU/memory/fd/queue growth, dropped events and clock/trust expiry alerts. Any security bypass blocks the release, even if availability/performance targets were otherwise achieved.

## 11 Test backups recovery updates and removal

Create application-visible markers before backup and at controlled times afterward. Record database/etcd/CA/DNS/config/trust snapshot points and encrypted recovery material under separate custody. Restore onto fresh isolated machines and measure the last recoverable marker and time to safe availability. Verify schema compatibility, identities, grants, certificate history/revocation, audit-chain continuity and off-box anchors. Check RPO/RTO against measured values.

The Compose `backup.sh`/`restore.sh` handle the local database lane only. The external HA database and etcd use their commissioned backup/restore procedures. For a disposable local-database restore:

```sh
scripts/operations/backup.sh --env-file /etc/secure-transmission/production.env \
  --output-directory /approved-backups --reason tester-recovery
scripts/operations/restore.sh --env-file /etc/secure-transmission/production.env \
  --backup /approved-backups/THE_MATCHING_BACKUP.tar.gz.age \
  --identity /secure-recovery/age-identity.txt --confirm-destructive-restore
```

Use the actual backup filename/output and matching signed attestation. Restore can replace data: execute only on the approved isolated recovery target, after recording the pre-restore safety backup and exact release/database identity. Do not disable safety validation to force recovery. Interrupt recovery only at approved checkpoints, then use the manual's exact `--resume-recovery` operation; the durable recovery marker must hold services closed until validation passes.

For software updates, authenticate a new candidate, import images on all scheduling nodes, back up, validate migrations and use atomic release/Helm activation. Test failed migration/rollout and a supported rollback. Helm/code rollback does not reverse schema changes. For Compose code-only rollback the signed migration sets must be identical and `--confirm-db-compatible` is required; otherwise follow a compatible signed backup restore. Never restore older firewall high-water state or retired signer IDs to regain access.

Exercise authorized break-glass under dual control, then revoke/rotate its credentials. Test signed endpoint upgrade/repair/rollback/uninstall on all supported targets. Before removal revoke the device and terminate active sessions; afterward verify no SA, route, grant or remaining credential can reach protected services. Delete/retain key references, trust, backups and logs only according to the approved lifecycle/retention decision. Removing a service or container alone does not erase those artifacts.

## 12 Gather evidence and make the release decision

Create one case directory per target under the external evidence root, for example `cases/NET-001/linux-01/`. Store the procedure version, tester, UTC time, expected/actual outcome, release/config hashes, relevant redacted command output, packet captures, metrics and audit/correlation IDs. Hash each retained file with SHA-256. Keep raw credentials and sensitive troubleshooting material in separately controlled storage; export only reviewed encrypted/redacted bundles through the approved media process.

Generate the complete result rows from the resolved machine inventory:

```sh
node deploy/testing/prepare-test-run.mjs \
  --machines /approved-evidence/RUN_ID/machines.json \
  --output /approved-evidence/RUN_ID/results.json
```

That command is the initial subset lane. For a broad campaign supply the approved plan on both commands:

```sh
node deploy/testing/prepare-test-run.mjs \
  --machines /approved-evidence/RUN_ID/machines.json \
  --coverage-plan /approved-evidence/RUN_ID/coverage-plan.json \
  --output /approved-evidence/RUN_ID/results.json
```

The broad report also contains a `coverage.rows` entry for every planned combination, including rows without machines. Keep every row. Set a required row to `PASS` only after all applicable cases on all its bound targets have accepted results; include execution time, tester, actual outcome and hashed summary evidence. An unassigned row cannot pass. For an approved deferred/excluded row, acknowledge its exact plan disposition and actual outcome in the result. Its plan approval evidence remains mandatory and is hash-checked. Adding a target after preparation changes inventory binding: create a new resolved inventory and result report, retaining the earlier campaign evidence.

This creates every applicable environment/endpoint pair as `NOT_RUN` and refuses to overwrite an existing result file. Record `PASS` only after the exact expected behavior and evidence exist. A scoped `NOT_APPLICABLE` requires a named approver/reason/time and retained scope-disposition evidence; an optional disabled service can be disposed this way. Missing production hardware trust or no-bypass containment is not optional scope merely because implementation is unfinished.

On completion, validate the report's completeness and artifact hashes:

```sh
node deploy/testing/validate-test-results.mjs \
  --machines /approved-evidence/RUN_ID/machines.json \
  --results /approved-evidence/RUN_ID/results.json \
  --evidence-root /approved-evidence/RUN_ID
```

For broad coverage add `--coverage-plan /approved-evidence/RUN_ID/coverage-plan.json` to that validation command. The summary distinguishes planned/required/passed/deferred/excluded/unassigned totals, `requiredCoverageComplete` and `allPlannedRowsPassed`. Any changed catalog/plan binding, missing baseline row, pending required row, mismatched target profile or failed evidence digest prevents acceptance. A report with approved deferrals can only support its named passing scope; `allPlannedRowsPassed` remains false. A subset report always has `broadCoverageAccepted: false` even when its case completeness check passes.

The helper checks rows, release/inventory binding and file hashes. It does not prove test execution, authenticate report signers or confer production acceptance. Reviewers must inspect the real captures/logs/measurements and independently authenticate the signed acceptance record. All applicable mandatory cases must pass; unresolved `NOT_RUN`, `FAIL` or `BLOCKED` rows prevent acceptance for that scope.

Complete the existing [commissioning contracts](../kubernetes/commissioning) with the actual retained evidence. Assemble/authenticate the production dossier, signer policy, artifact custody and site-specific guards. Point `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH` at the external real database report and run the production readiness blocker gate. It must remain blocked until all 13 production rows, credential incident closure, external approvals and live evidence are complete. Record the customer/security/platform/network/PKI/Windows/macOS/Linux/database/operations acceptance owners.

Deliver the signed evidence manifest, results and defects, exact supported-platform matrix, as-built network/service inventory, sealed recovery instructions, patch/rotation schedules, operator training record and escalation contacts. State separately whether the outcome is functional acceptance, an approved limited pilot or complete production acceptance. Retain the exact tested packages and recovery copies under the site's custody/retention policy.
