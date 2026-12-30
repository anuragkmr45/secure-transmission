# Secure Transmission Control Plane

Secure Transmission currently implements an offline-first control plane for
governing access to internal ERP and industrial applications in an air-gapped
campus. The target product now also includes a managed Windows VPN client, HA
VPN gateways, and a stateful firewall data plane. Linux and macOS functional
acceptance clients are now implemented alongside Windows; see the
[endpoint support matrix](client/README.md) and the
[customer simulation tester runbook](deploy/testing/CUSTOMER-SIMULATION-RUNBOOK.md).
Native macOS compilation/signing and Linux/macOS target acceptance remain
required. The target architecture is
defined in
[Docs/ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter](Docs/ARCHITECTURE.md#ref-demo-28-vpn-firewall-client-product-charter).

For the current bulk-onboarding LAN MVP presentation, including signup/TOTP,
per-device client delivery, the mTLS-bound application catalog, and
the PQC-grade architecture evidence workflow, use
[Docs/DEMO.md#ref-demo-44-lan-demo-mvp-operator-runbook](Docs/DEMO.md#ref-demo-44-lan-demo-mvp-operator-runbook).
The lower-level per-device mutual-TLS application path remains documented in
[Docs/DEMO.md#ref-demo-27-secure-application-tunnel-demo](Docs/DEMO.md#ref-demo-27-secure-application-tunnel-demo).

This repository now contains executable software. It began as the architecture pack in `Docs/`; the implemented scope and production boundary are defined in [Docs/STATUS.md#ref-operations-23-implemented-platform-and-production-boundary](Docs/STATUS.md#ref-operations-23-implemented-platform-and-production-boundary).

The [24 October 2026 readiness review](READINESS-REVIEW.md) records current
findings, fixes and verification. The complete product remains blocked for
production. Use the [air-gapped installation guide](deploy/AIR-GAPPED-INSTALLATION.md)
for release preparation, media imports/exports, target prerequisites and recovery.

## What This Release Provides

- Fastify/TypeScript REST API and PostgreSQL schema.
- Static, dependency-light administration portal.
- Applications, identities, devices, policies, change requests, and audit records.
- Default-deny gateway policy decisions based on user, device, group, source zone, posture, MFA strength, and application lifecycle.
- Named administrator sessions, fresh-MFA access-control mutations, service tokens, explicit RBAC, CSRF protection, rate limiting, and strict input limits.
- The admin portal source allow-list is restricted to commissioned
  administrator device/jump-host or management VLAN CIDRs in production.
- Production OIDC full and delegated admin sessions can be required to carry
  an allow-listed administrator-device claim before admin actions are accepted;
  each request rechecks that the bound administrator device remains commissioned.
- Append-only, cryptographically chained audit events.
- Deterministic DNS, reverse-proxy, firewall, and policy-bundle exports.
- One-use, device-bound tunnel assertions, authoritative tunnel sessions,
  heartbeat leases, revocation events, and signed exact-tuple gateway policy
  snapshots.
- A fail-closed strongSwan/IKEv2 gateway adapter and an independently signed
  nftables firewall reconciler with atomic, fsync'd state and authenticated
  kernel-apply acknowledgement publication, short readiness leases, capacity
  enforcement, and administrator activate/drain/disable control.
- A classical strongSwan/IKEv2 production transport path, an isolated
  superseded OpenVPN/OpenSSL hybrid-PQ spike for historical evidence, and an
  acceptance-gated on-premises Kubernetes HA package.
- A Windows client security foundation with TPM/CNG enrollment seams, native
   WFP policy, strict OIDC/JWKS validation, an OIDC-to-broker-session bridge, a
   no-PFX mTLS broker client, a protected-DNS transition adapter, bounded IPC
   rejection containment, and a runnable fail-closed Windows service
   composition root.
- Liveness, readiness, Prometheus metrics, structured logs, graceful shutdown, and transactional migrations.
- Hardened single-host Compose packaging with two API instances behind HTTPS
  NGINX for development, demonstrations, and scoped LAN commissioning.
- Offline release, SBOM/checksum, smoke-test, backup, restore, rollback, and support-bundle tooling.
- A command-level forward deployment and troubleshooting manual.

These VPN components are production-oriented implementation slices, not a
production-approved VPN release. The Windows service starts only with a
protected commissioned configuration and installs WFP before reporting
readiness; tunnel connection remains acceptance-gated until target
strongSwan/IKEv2/IPsec packet-path proof, TPM attestation
enrollment/renewal lifecycle, signed installer, accepted production IdP
contract, and independent early-boot WFP evidence are integrated. The current
production target is classical IKEv2/IPsec first; strict PQC is blocked until a
PQ-capable IKE client proves RFC 9370/ML-KEM negotiation and downgrade
rejection. Physical no-bypass routing, four-node N+1 load/failover, and
target-hardware soak remain acceptance gates. CA/HSM, authoritative DNS,
identity, RADIUS/NAC, SIEM, physical
network/HA, and other-team services remain replaceable production
integrations. A site is accepted only after the full system passes
commissioning.

The Compose topology does not mount the production broker client CA/CRL and
does not enable the dedicated mTLS VPN-broker path. Use it for the portal and
disposable LAN demo only. The path intended for eventual production is the
acceptance-gated Kubernetes/node-resident deployment in `deploy/kubernetes/`.

## Target VPN/Firewall Product

- A signed Windows service and UI with OIDC password/TOTP login.
- TPM-generated, non-exportable device keys and silent certificate enrollment/renewal;
  no client PFX bundle or bundle password.
- Explicit user/device/application grants, including either any authenticated
  user on an approved device or selected users/groups.
- A real user and MFA result cryptographically bound to the device and tunnel
  session.
- A reviewed strongSwan/IKEv2/IPsec production transport using Linux XFRM,
  UDP 500/4500, certificate authentication, AEAD ESP, bounded lifetimes, and a
  gated strict RFC 9370/ML-KEM hybrid profile when supported.
- WFP, gateway, routed firewall, and backend enforcement that leave no direct
  client-to-application path.
- On-premises Kubernetes HA, multiple gateway/firewall nodes, N+1 capacity, and
  acceptance at 300 test sessions for the 200-concurrent-user requirement.

The repository implements foundations for each item. The remaining integration
and acceptance gates are tracked in
[Docs/STATUS.md#ref-demo-29-vpn-firewall-implementation-status](Docs/STATUS.md#ref-demo-29-vpn-firewall-implementation-status);
the complete installation sequence is
[Docs/OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide](Docs/OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide).

## Repository Layout

```text
client/                 Windows .NET client and Java desktop/IPC modules
demo/                   Disposable demo application, gateway, proxy, and PKI helpers
deploy/                 Local, NGINX, systemd, and Kubernetes deployment assets
Docs/                   Indexed architecture, commissioning, and operations pack
firewall-reconciler/    Signed full-snapshot nftables enforcement service
gateway-agent/          strongSwan/IKEv2 authorization and policy-delivery agent
governance/             Machine-readable production governance decisions
scripts/                Operator automation and acceptance guards (see scripts/README.md)
server/                 TypeScript API, domain logic, migrations, CLI, and tests
shared/                 Cross-service signed-envelope and cryptographic helpers
spikes/                 Isolated, non-production protocol experiments
support-assistant/      On-premises support assistant service
trackers/               Generated production status views and source data
web/                    Static administration portal, tools, and UI tests
compose*.yaml           Local, demo, and packaging topologies
```

## Quick Verification

Prerequisites for source verification are Node.js 22 or newer and npm. The
integration/smoke deployment also requires Docker Engine and Docker Compose
v2. On this Windows PowerShell workspace use `npm.cmd`; on Linux use `npm`.

```powershell
npm.cmd --prefix server ci
npm.cmd --prefix server run typecheck
npm.cmd --prefix server test
npm.cmd --prefix server run build
npm.cmd --prefix web test
npm.cmd --prefix gateway-agent run check
npm.cmd --prefix firewall-reconciler run check
docker compose --env-file .env.example --profile local-db --profile operations config --quiet
```

Dependencies are pinned by `server/package-lock.json`. Do not replace `npm ci` with an unreviewed dependency update in a release build.
The default server test skips 25 database-gated tests when `TEST_DATABASE_URL`
and capacity mode are absent. Use
`node scripts/assurance/run-server-postgres-integration-gate.mjs`, then
`node scripts/assurance/run-server-postgres-integration-gate.mjs --include-capacity --target-sessions=300 --minimum-sessions=300 --output=<external-evidence-store>/server-postgres-integration-evidence.json`,
to require real PostgreSQL execution before production acceptance. Point
`SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH` at that external evidence
report before running the release blocker gate. The
fresh-PostgreSQL procedure in
[Docs/OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide](Docs/OPERATIONS.md#ref-operations-30-on-prem-vpn-firewall-end-to-end-guide)
reproduces the authorization-race and 300-session evidence.

The Windows client uses its pinned .NET SDK and has a separate build procedure
in [client/windows/README.md](client/windows/README.md). Hybrid-PQ and
Kubernetes verification procedures are documented in their respective
directories.

## Deployment

For a Windows-hosted demonstration that other PCs can reach on the same LAN,
see [Docs/DEMO.md#ref-demo-windows-lan-demo](Docs/DEMO.md#ref-demo-windows-lan-demo). For the complete
split-host procedure with separate VPN/control-plane, application, and Windows
client PCs, use the scalable multi-PC setup, per-device packaging,
access-policy, recovery, and teardown guide:
[Docs/DEMO.md#ref-demo-45-demo-setup-guide](Docs/DEMO.md#ref-demo-45-demo-setup-guide).
For the current `192.168.0.9` single-host server/application topology and its
complete client-onboarding flow, use
[Docs/DEMO.md#ref-demo-46-current-demo-end-to-end-guide](Docs/DEMO.md#ref-demo-46-current-demo-end-to-end-guide).
The helpers keep the API and PostgreSQL private while publishing only the
explicit LAN demo listeners.
For the shortest presentation procedure, use [DEMO-RUNBOOK.md](DEMO-RUNBOOK.md).

For an air-gapped target, build the release on a controlled connected/internal-mirror build station, export every pinned image, generate the SBOM and checksums, sign the checksum file, and transfer the complete release bundle. Copying source alone is not sufficient unless the target has the approved local package and container-image mirrors.

The high-level deployment is:

```bash
VERSION=1.0.0
CANDIDATE_ENV=/etc/secure-transmission/candidates/${VERSION}.env
sudo install -d -m 0700 -o secure-transmission -g secure-transmission \
  /etc/secure-transmission/candidates
sudo test ! -e "$CANDIDATE_ENV"
sudo test ! -L "$CANDIDATE_ENV"
sudo install -m 0600 -o secure-transmission -g secure-transmission \
  .env.example "$CANDIDATE_ENV"
# Commission the candidate and apply deploy/release/release.env before continuing.
sudo -u secure-transmission -- ./scripts/operations/generate-secrets.sh --env-file "$CANDIDATE_ENV"
sudo -u secure-transmission -- ./scripts/operations/install.sh --env-file "$CANDIDATE_ENV" \
  --image-archive deploy/release/images.tar \
  --trusted-public-key /etc/secure-transmission/trust/release-signing-public.pem \
  --connect-address 127.0.0.1
```

Successful activation has now created the canonical `production.env`. Only then
run post-activation operations against it:

```bash
sudo -u secure-transmission -- ./scripts/operations/bootstrap-admin.sh --env-file /etc/secure-transmission/production.env \
  --username alice.admin --display-name "Alice Admin" \
  --password-file /secure-input/alice.password \
  --mfa-enrollment-output-file /secure-output/alice-admin-mfa-enrollment.json
sudo -u secure-transmission -- ./scripts/operations/smoke.sh --env-file /etc/secure-transmission/production.env \
  --connect-address 127.0.0.1
```

Every upgrade follows the same candidate rule: copy the active
`production.env` to a new regular, non-symlink
`/etc/secure-transmission/candidates/<version>.env`, keep it mode `0600` and
owned by `secure-transmission`, then make release-specific changes only in that
candidate. Run preflight and deploy against the candidate. Never edit or
overwrite `production.env`; successful activation alone copies the validated
candidate into that canonical path. Routine operations and rollback continue to
use `production.env`.

Persistent site/data identity settings and keys are not release settings. In
particular, database identity, field-encryption material, policy/backup signing
keys and key IDs, release trust anchors, and the commissioned site identity must
remain unchanged in an ordinary software candidate. Rotate or migrate them only
through a separately approved site/data-migration runbook with recovery and
consumer-trust updates.

Use the exact options supported by the release scripts and do not skip their configuration/secret checks. The full procedure, production gates, backup/restore, rollback, and symptom-driven playbooks are in [Docs/OPERATIONS.md#ref-operations-24-forward-deployment-engineer-manual](Docs/OPERATIONS.md#ref-operations-24-forward-deployment-engineer-manual).

The supplied one-host Compose topology proves control-plane
application-process failover and the scoped LAN demo; it is appropriate for
development and lab commissioning, not as VPN/HA acceptance. Campus
production requires separate failure domains plus HA PostgreSQL, DNS,
CA/revocation, gateway, proxy, firewall, logging, and backup servicesâ€”or a
formally accepted, time-bound exception.

## API Entry Points

The API is versioned under `/api/v1`.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/health/live` | Process liveness; no dependency check |
| `GET /api/v1/health/ready` | Database/schema readiness |
| `GET /api/v1/metrics` | Prometheus-format operational metrics |
| `POST /api/v1/auth/login` | Named administrator login |
| `GET /api/v1/auth/me` | Current session and CSRF token |
| `POST /api/v1/policy/decide` | Scoped gateway authorization decision |
| `GET /api/v1/audit-events` | Authorized audit search |
| `GET /api/v1/audit-events/verify` | Audit-chain verification |

The server exposes the full current route contract in its source and tests. Browser mutation requests require the `X-CSRF-Token` returned for the current server-side session. Gateway callers use a separately issued, least-privilege service token and should be further protected with network policy and mTLS at the ingress layer.

## Security Defaults

- No default administrator, password, service token, or development TLS certificate is valid for production.
- Clear session and service tokens are never stored in PostgreSQL.
- Passwords use a memory-hard salted KDF and constant-time verification.
- Sessions are server-side, expiring, revocable, secure-cookie based, and CSRF-bound.
- Authorization is permission based; UI visibility is not an enforcement boundary.
- Missing identity/device/application facts produce a deny decision.
- Audit records are append-only in the database and cryptographically chained.
- Secrets and TLS private keys are mounted from host-controlled files, not committed or built into images.
- API/database ports remain private; HTTPS NGINX is the only management listener.

See [SECURITY.md](SECURITY.md) for reporting and emergency handling.

## Documentation Map

The documentation is consolidated into four standalone guides. Each includes its detailed reference procedures; no former numbered document is required.

- [Architecture](Docs/ARCHITECTURE.md): current system, trust boundaries, flows, contracts and design reference.
- [Operations](Docs/OPERATIONS.md): deployment, monitoring, commissioning, incident response and recovery.
- [Demo](Docs/DEMO.md): setup, onboarding, presentation, denial checks and cleanup.
- [Done and remaining work](Docs/STATUS.md): implemented source, actual engineering gaps, unexecuted validation and production blockers.
- [Current readiness review](READINESS-REVIEW.md): 24 October findings, corrected defects, fresh checks and remaining release conditions.
- [Air-gapped installation and operations](deploy/AIR-GAPPED-INSTALLATION.md): build/media preparation, installation paths, imports/exports, updates and recovery.

The historical 21 September 2026 review used file inspection only. The current
readiness review records the later source checks and test execution; production
acceptance remains outstanding.
## Release Rule

A green build establishes software readiness. It does not establish campus readiness. The release is complete only when the signed commissioning report proves identity/device positive and negative cases, DNS and revocation behavior, proxy compatibility, HA/recovery, complete audit evidence, and direct-IP denial from every in-scope client zone.
