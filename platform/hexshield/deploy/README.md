# Deploying HexShield

The [Docker Compose stack](compose/docker-compose.yml) is the reference
deployment for local verification. Start with the [base lab](../README.md#local-environment)
or the [step-by-step guide](lab/LAB_DEPLOYMENT_GUIDE.md).
The reference setup is for an isolated development host. Its loopback API
allows an explicit lab authentication opt-out and its database settings
include a lab-only transport exception. Keep it off untrusted networks.

## Choose a workflow

| Goal | What to use | What to check |
| --- | --- | --- |
| Explore the dashboard and REST API | Default Compose services via [lab-up.sh](lab/scripts/lab-up.sh) | PostgreSQL, API and worker. Check `/readyz` and `/dashboard`. This does not start Envoy. |
| Test local operator login | [Local authentication overlay](compose/docker-compose.local-auth.yml) | Configure the local admin email and prepare protected development credentials. The API hosts the dashboard. |
| Exercise development issuance | `pki` profile and [CP2 instructions](../docs/runbooks/CONTROL_PLANE_CORE.md#cp2-pki-bootstrap-path) | A local step-ca uses the DNS-01 fixture. Verify issuance and cleanup separately from application activation. |
| Verify a protected route | `gateway` profile and [CP3 instructions](../docs/runbooks/CONTROL_PLANE_CORE.md#cp3-gateway-bootstrap-path) | Prepare certificates and backend mTLS first. Check the Envoy route, xDS/SDS acknowledgements and independent probe. |
| Connect a separate HexDNS lab | [External gateway instructions](../README.md#external-hexdns-lab) | Approved lab network, Manager endpoint, authoritative DNS, trust and correctly scoped credential files. |
| Check failover or telemetry | `ha` or `observability` in the [profile inventory](../docs/architecture/HEXSHIELD_V1_SYSTEM_ARCHITECTURE.md#exact-docker-profiles) | The former adds secondary API and worker instances. The latter adds metrics, alerting and telemetry services. |

The base lab needs Node.js 20 or newer, npm, Docker with a reachable daemon,
Compose and curl for automatic readiness checks. Before startup, review the
lab environment and run `npm run cp3:prepare-dev-auth` to prepare the probe
secret. Use `npm run cp2:prepare-pki-dev` before the local CA profile.
Keep generated credentials and rendered configuration private.

## Offline and Kubernetes artifacts

The [offline packaging runbook](../docs/runbooks/OFFLINE_AIRGAP_PACKAGING.md)
covers bundle creation, checksums, inventory and attestation checks. A site
also needs trusted images, a package source, approved key custody, its own CA
and DNS arrangements, and a tested recovery plan. Local bundle verification
does not approve a production installation.

- The [Helm chart](helm/hexshield/) describes a cert-manager DNS-01 webhook design. It includes no live webhook implementation.
- The [Secure Transmission manifests](kubernetes/secure-transmission-provider/) deploy one optional snapshot provider. See its [contract and constraints](../docs/integrations/secure-transmission/PROVIDER_INTEGRATION.md).
- Production deployment of the whole platform remains subject to [release approval](../docs/release/HEXSHIELD_V1_GO_NO_GO.md). Follow the [security requirements](../docs/security/SECURITY_INVARIANTS.md) for TLS, mTLS, scoped credentials and audit handling.
