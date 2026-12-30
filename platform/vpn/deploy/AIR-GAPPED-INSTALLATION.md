# Secure Transmission air gapped installation and operations

**Status on 24 October 2026: the complete product is not approved for production installation.** This guide explains the existing installation paths and the remaining commissioning sequence. Complete the engineering and acceptance blockers in [the readiness review](../READINESS-REVIEW.md) before using the production lane. Commands below are for the controlled build/acceptance machines and customer Linux servers; they were not installed or executed as a deployment on the review PC.

## Choose the deployment scope

| Scope | Package | Boundary |
| --- | --- | --- |
| Control-plane lab or approved limited pilot | Signed archive from `scripts/operations/build-offline-bundle.sh`; Docker Compose. | API/web/PostgreSQL images only. No complete HA VPN or production broker path. |
| Intended campus production | `deploy/kubernetes/` plus node-resident gateway/firewall services, production client and commissioned external services. | Requires the complete site bundle, signed evidence, customer services and physical no-bypass routing. |

The production topology requires at least three Kubernetes control-plane nodes, three control-workload workers and four dedicated gateway/firewall workers across three independent failure domains. Size bandwidth, crypto, storage, database pools and recovery capacity from the actual workload. Four gateways at 100 acceptance sessions each are intended to retain 300 sessions after one gateway is lost; this is not a measured throughput guarantee.

The chart does not create the external load balancers, CNI, HA PostgreSQL, IdP/MFA, CA/RA/HSM/revocation, DNS/NTP, SIEM/WORM, backup infrastructure, protected applications or physical network ACLs. Commission each through its own supported offline installation procedure. Two-host demo exceptions are confined to the documented acceptance stage.

## Prepare outside the air gap

1. Freeze a reviewed source revision and record its hash, release version, architecture, supported OS/client builds and change owner. Export the required source without `.git`, runtime state or credentials. Previously exposed demo secrets must never become site credentials.
2. On an approved connected or internally mirrored build machine, stage locked npm dependencies; the pinned .NET SDK/NuGet and JDK/Gradle/JavaFX inputs for client builds; OS/kernel/runtime packages; Node; strongSwan; nftables/conntrack; and the approved Kubernetes/containerd/CNI/Helm tools and images. Include transitive packages, repository signing keys, license notices and the matching CPU architecture. The production nodes should consume built artifacts rather than build from source.
3. Run server and component checks, native client tests/builds, Helm/schema validation, real PostgreSQL integration and the required target acceptance. Use a disposable acceptance database, never the live production database, for test suites that apply migrations and create fixtures.
4. Produce prebuilt images and a signed Windows client release. Record SBOMs, provenance, license/support decisions and vulnerability dispositions for the exact bytes. Check scanners against a dated, authenticated advisory database. No current vulnerability scan was performed by this review.
5. For Kubernetes, follow [the bundle procedure](kubernetes/README.md#1-build-the-offline-bundle-in-a-connected-staging-environment). Complete `artifacts.lock.tsv` from [the example](kubernetes/offline/artifacts.lock.example.tsv), including every control-plane, etcd, CoreDNS, pause, CNI and project image; tools, chart, schema archive and all node OS packages. Add the support image only if that feature is approved and enabled. Remove every `CHANGE_ME` value. Bind archive hashes and canonical runtime image digests.
6. For the control-plane Compose lane, the existing builder is:

   ```sh
   scripts/operations/build-offline-bundle.sh \
     --version 1.0.0 \
     --signing-private-key /secure/release-private.pem \
     --signing-key-id release-2026-a
   ```

   Run this only on the build machine: it performs dependency installation, tests, image builds, SBOM/scans and image export. It does not produce the complete Kubernetes/node-resident/client release. Avoid skip flags in the normal release; documented exceptions require scoped approval and expiry.

7. Sign the final transport archive/checksum and authenticate the Kubernetes lock, images and chart under the approved release-signing policy. Transfer the verification public-key fingerprint through a separate authenticated channel. An unsigned checksum can detect accidental corruption but cannot establish an authorized release.

Keep release, policy, backup and device/CA signing keys separate. The release signing private key remains at the signing authority. Generate site service/field-encryption keys through the approved ceremony; TPM device private keys stay on the client. Escrow recovery material under separate custody, and test recovery before commissioning.

## Move material into and out of the site

| Direction | Allowed material and treatment |
| --- | --- |
| Into the air gap | Approved signed releases, client packages, OS patches, advisory databases, public trust anchors, CRLs, signed provider metadata and site-approved model/knowledge artifacts. Record source/destination, media ID, hashes, signer, release/change and receiving custodian. |
| Across the boundary when required for enrollment | Public CSR and attestation evidence, then CA-signed public certificates and trust material. Use the commissioned CA/RA workflow. Private device keys remain in the TPM. |
| Within the site | Authenticated API/policy/control traffic and encrypted application traffic over explicitly commissioned internal routes. Internal service access is still necessary in an air gap. |
| Out of the air gap | Approved redacted diagnostics, selected audit/acceptance evidence and, only under the recovery policy, encrypted backups. Review content and classification before export; sign/hash the export manifest and encrypt to the authorized recipient. |

Use a quarantine/scanning station and approved write-protected or controlled media. Reverify hashes after each copy and retain custody receipts. Do not copy runtime directories, `.env` files, credential stores, full Git history, CA/signing private keys or raw database/log captures into ordinary support exports. A support bundle may still contain sensitive hostnames and identifiers after automated redaction.

At the destination, use already trusted verification tools and the separately provisioned public key **before extracting or executing bundle code**. For the Compose transport artifacts:

```sh
openssl pkeyutl -verify -rawin -pubin \
  -inkey /etc/secure-transmission/trust/release-signing-public.pem \
  -in secure-transmission-1.0.0.tar.gz.sha256 \
  -sigfile secure-transmission-1.0.0.tar.gz.sha256.sig
sha256sum --strict --check secure-transmission-1.0.0.tar.gz.sha256
```

Extract the authenticated archive as the deployment account into a new empty version directory. The Compose archive has one `secure-transmission-<version>` wrapper directory: remove that wrapper level so `compose.yaml` sits directly in `/opt/secure-transmission/releases/<version>`. Apply equivalent authenticated-archive and lock-signature checks to the Kubernetes bundle. Its `verify-bundle.sh` checks hashes and lock structure; it does not verify a signature by itself.

## Commission the air gapped infrastructure

Complete the site workbook and fill the site configuration with real subnets, hostnames, certificate SANs, identity/device claims, DNS/time sources, gateway pools, VIPs, logging destinations, RPO/RTO and owners. Keep the site files in protected configuration storage outside the immutable release directory.

Use hardened patched Linux servers, supported Windows/TPM clients and the approved local package repositories. Import every offline OS/runtime prerequisite before application installation. For Kubernetes, the checked-in pins are Kubernetes 1.36.3 and Helm 4.2.3; use reviewed locks and support policy when changing them. The current offline installer expects a `linux-amd64/helm` archive layout; another architecture requires a reviewed installer/toolchain change.

| Traffic | Required boundary |
| --- | --- |
| Administrator to portal | Internal HTTPS from approved management/jump-host CIDRs and commissioned administrator devices. |
| Client to IdP/enrollment/broker | Dedicated internal HTTPS/TLS sockets, appropriate public or mTLS authentication, correct SANs and fresh CA/revocation material. |
| Client to gateway | IKEv2 UDP 500/4500 and the IPsec packet handling required by the commissioned NAT/ESP profile. |
| Gateway/firewall to backend | Only the exact protected application endpoints allowed by current signed policy; deny direct client-to-backend routes. |
| API/integration workers to dependencies | Explicit database, IdP, CA/revocation, HexDNS/HexShield, DNS/time and telemetry destinations. PostgreSQL requires verified TLS identity in production. |
| Operations | Separate monitoring, backup, registry/mirror and management networks with approved identities. No implicit internet route. |

Take concrete ports/CIDRs from completed site values and the rendered manifests. Do not expose NodePorts, the database, metrics, VICI or service-control sockets broadly. Validate source-IP preservation through load balancers before relying on CIDR checks. Verify that CRL/OCSP, OIDC discovery/JWKS and time services work entirely inside the site; public internet endpoints will not work in the air gap.

## Install the intended production platform

Follow [the Kubernetes runbook](kubernetes/README.md) for the full commands and ordering:

1. Provision redundant Kubernetes API and application load balancers and the commissioned per-gateway endpoints. Each gateway needs its own immutable advertised endpoint; a shared UDP gateway VIP is forbidden. Prepare the three control-plane and worker roles, time synchronization, containerd, offline CNI material and independent failure domains. Keep gateway workers' kubelet, strongSwan and gateway services stopped until their firewall baseline is installed; do not bootstrap/join the cluster yet.
2. After authenticating the bundle, import its locked images into containerd on **every node that may schedule them**:

   ```sh
   sudo deploy/kubernetes/offline/import-images.sh \
     /media/BUNDLE /media/BUNDLE/artifacts.lock.tsv
   ```

   Import into the Kubernetes containerd store, not an unrelated Docker image store. The importer verifies the loaded references against locked digests. Missing images should cause an offline failure rather than a public pull.
3. On all four gateway/firewall workers, install and verify the node-resident default-drop firewall before kubelet/strongSwan/gateway startup as described in [step 6](kubernetes/README.md#6-install-the-preferred-node-resident-firewall-gate). Stage approved Node/strongSwan/nftables/conntrack binaries, protected configs, policy/ACK trust, client CA/CRL and durable high-water state. Commission the VICI socket, XFRM interfaces, IKE/ESP proposals, routing and systemd failure dependencies. Then bootstrap/join with the reviewed kubeadm templates, install the locked local CNI manifest, apply role labels/taints and default-deny namespaces, and validate the cluster. The experimental DaemonSet data-plane lane is acceptance-only.
4. Create pre-existing Kubernetes Secrets and required PVCs through the customer secret process; Helm does not generate production secrets. Configure the HA database TLS name/CA, OIDC/JWKS, mTLS client CA/CRL, signing keys and integration trust. Keep the optional support service disabled until its production caller-authentication and operational contract is accepted.
5. Complete and validate `site-values.yaml`, the external-access contract, signed acceptance dossier and evidence manifest. For a functional acceptance deployment use the explicit acceptance stage; do not label unfinished work as production to bypass promotion requirements.
6. Render/schema-validate and perform the runbook's server-side dry-run. Then, only with the required approved manifest and production conditions satisfied:

   ```sh
   deploy/kubernetes/offline/install-chart.sh \
     /media/BUNDLE \
     /secure/site-values.yaml \
     /evidence/manifest.json \
     /secure/external-access-commissioning.site.json
   ```

   The installer uses locked local Helm/chart artifacts, checks image bindings and calls atomic Helm install/upgrade. The migration Job precedes API rollout. Workloads use `imagePullPolicy: Never`. The external-access contract and the supplied manifest must match the commissioned values.
7. Install each commissioned endpoint client through its authenticated package/enrollment workflow and provision public trust and per-device binding. The [endpoint implementation matrix](../client/README.md) and [OS coverage plan](testing/OS-COMPATIBILITY-MATRIX.md) identify Windows, macOS and Linux sources and their distinct prerequisites. Use the [tester runbook](testing/CUSTOMER-SIMULATION-RUNBOOK.md) for exact native builds, installation and registration. Prove hardware-backed enrollment/renewal/revocation, user MFA and containment on the actual target. Production remains blocked by the recorded hardware identity, isolation, containment and signed-release gaps; the Unix acceptance clients explicitly deny production mode. Demo PFX distribution and functional acceptance keys do not satisfy this production step.

## Install only the control plane for a scoped lab

The detailed [forward deployment manual](FORWARD-DEPLOYMENT-MANUAL.md) specifies the dedicated account/UID/GID, protected paths, TLS, signed site config, service startup and recovery. Existing target prerequisites include Docker/Compose, OpenSSL 3, `age`, `jq`, `curl`, GNU tools, locking and local DNS/time.

Create a unique protected candidate such as `/etc/secure-transmission/candidates/1.0.0.env` from `.env.example` on first install. Apply `deploy/release/release.env`, site values, real keys and certificate paths to that candidate; remove all placeholders. Then run as the commissioned deployment account:

```sh
CANDIDATE_ENV=/etc/secure-transmission/candidates/1.0.0.env
scripts/operations/generate-secrets.sh --env-file "$CANDIDATE_ENV"
scripts/operations/install.sh --env-file "$CANDIDATE_ENV" \
  --image-archive deploy/release/images.tar \
  --trusted-public-key /etc/secure-transmission/trust/release-signing-public.pem \
  --connect-address 127.0.0.1
```

Use `127.0.0.1` only when the commissioned listener is reachable there; otherwise supply its actual bind address. Successful activation creates the canonical `production.env`. Bootstrap the named administrator using the manual's protected password and MFA output files, then run `smoke.sh` against that canonical environment. Do not edit or replace the active `production.env` manually. This lane remains control-plane verification and cannot prove the full VPN path.

## Accept the release before handing it over

Run repository preflight, real PostgreSQL integration/capacity and the site-specific dossier/promotion guards from the exact release candidate. Example PostgreSQL evidence command on the acceptance build machine, with `TEST_DATABASE_URL` already supplied securely:

```sh
node scripts/assurance/run-server-postgres-integration-gate.mjs \
  --include-capacity --target-sessions=300 --minimum-sessions=300 \
  --output=/approved-evidence/server-postgres-integration.json
export SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH=/approved-evidence/server-postgres-integration.json
node scripts/assurance/run-production-readiness-blocker-gate.mjs
```

Evidence must reside outside the source tree, including through filesystem links. The blocker gate requires all 13 distinct production rows accepted with evidence, source hashes, approver and retest date, plus explicit secret-remediation closure. That closure records `closureEvidence.credentialRotationSha256`, `historyPurgeSha256`, `approver` and a valid UTC `approvedAt` alongside the recorded purge. These metadata checks do not authenticate reports or replace signed custody and independent acceptance.

Retain witnessed results for positive/negative access, concurrent revocation/redemption, all supported client builds, direct-IP and IPv6/DNS bypass, CRL/signer rollover, time drift, NAT/MTU/rekey, load and gateway/node failure, partitions, disk-full/power-loss recovery, backup restore and interrupted upgrades. Check liveness and readiness separately, received audit events, exact firewall/XFRM state and packet captures. Declare production only after security/customer approval of the exact released artifacts and completed tests.

## Updates recovery and removal

Every update repeats the signed-media process with a new version directory, reviewed migration compatibility and pre-change backups. For Compose, copy the active environment to a new protected candidate and apply release-specific changes there; deployment activates the canonical file only after validation. Preserve database/site identity, encryption keys and consumer trust unless following a separate approved migration or rotation procedure.

For Kubernetes, take tested etcd and HA PostgreSQL backups and retain the signed previous chart/images/values. Repeat image import on relevant nodes before an atomic upgrade. Helm rollback does not reverse a database migration; use a reviewed forward fix or a tested compatible database restore. Never restore an older firewall high-water state to reenable stale grants.

The Compose `backup.sh` and `restore.sh` support the local-database lane. They do **not** back up or restore the production external HA database. Use that database's commissioned procedure, including keys, WAL/retention and witnessed RPO/RTO recovery. Keep `age` recovery identities offline under separate custody and test recovery on isolated infrastructure. The Compose recovery marker intentionally holds services closed after an interrupted destructive restore; use the exact resume procedure in the forward manual.

For diagnostics, `scripts/operations/support-bundle.sh` produces an encrypted redacted bundle for the Compose lane. Inspect it within the site before approved export. Collect Kubernetes/node-resident evidence through the corresponding site procedures. Export only what the incident/recovery authority approves, with hashes, encryption, retention and a custody receipt.

To decommission, revoke users/devices/service tokens and certificates, terminate tunnels, remove grants, verify backend denial, take the approved final archives, then remove workloads/services and the signed client using their authorized uninstall procedure. Retire trust anchors and keys only after confirming no remaining consumer needs them. Retain or erase databases, logs, backups, media and TPM key references according to the customer's retention and sanitization decision; removing containers alone does not remove that material.
