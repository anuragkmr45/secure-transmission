# cert-manager DNS01 Webhook Design

S13 defines the HexShield Kubernetes integration shape for cert-manager DNS01
automation with HexDNS. It is a design and template foundation only; it does
not implement a live webhook binary, start controllers, contact Kubernetes, call
step-ca, or call HexDNS.

## Boundary

```text
cert-manager
  -> HexShield HexDNS DNS01 webhook
  -> HexDNS Manager API
  -> HexDNS authoritative DNS path
```

HexDNS remains the DNS authority. The webhook design must use the HexDNS
Manager API only. It must never call PowerDNS directly, never write directly to
HexDNS PostgreSQL, and never write zone files.

## Rendered Bundle

HexShield can render a design bundle with:

```bash
node cmd/hexshield/hexshield.js render kubernetes \
  --config examples/config/hexshield.prod-mtls.yaml \
  --namespace hexshield-system \
  --issuer-name hexshield-step-ca \
  --certificate-name signage-api \
  --fqdn signage-api.prod.infra.local \
  --dns-zone prod.infra.local \
  --json
```

The bundle includes:

- webhook `Deployment` and `Service`
- cert-manager `ClusterIssuer`
- cert-manager `Certificate`
- trust-manager `Bundle`
- restrictive `NetworkPolicy`
- design `ConfigMap` documenting Manager API path and required dns01 scopes

The output references Kubernetes Secret names and keys, but it does not include
raw tokens, raw DNS-01 TXT values, passwords, private-key material, or
Authorization headers.

## HexDNS Mapping

The webhook must map cert-manager calls to the verified HexDNS contract:

| cert-manager operation | HexDNS Manager API operation |
| --- | --- |
| `Present` | `POST /api/v1/integrations/acme-dns01/present` |
| `CleanUp` | `POST /api/v1/integrations/acme-dns01/cleanup` |
| propagation self-check | `POST /api/v1/integrations/acme-dns01/check` |

Required service account profile:

```text
hexshield_acme_dns01_writer
```

Required scopes:

```text
dns01:read
dns01:present
dns01:cleanup
dns01:check
dns01:zone:<zone-name>
```

Do not grant broad record, zone, or DNS administrator permissions.

## Secret Handling

The rendered design expects an existing Kubernetes Secret containing the
HexDNS Manager API service account token. The token is mounted as a file and
is not rendered into manifests.

Raw DNS-01 TXT values are write-only request payload data. They must be redacted
from logs, errors, Kubernetes Events, metrics labels, rendered examples, and
tracker evidence.

## Network Policy

The rendered `NetworkPolicy` restricts webhook ingress to the cert-manager
namespace and egress to:

- HexDNS Manager API pods on TCP 443
- Kubernetes DNS on TCP/UDP 53

If a deployment uses an external Manager API endpoint, platform teams should
route it through an approved egress gateway or CNI policy that preserves this
least-privilege model.

## Deferred Work

Later slices may add:

- live webhook server implementation
- APIService registration details
- Helm template rendering in CI
- live cert-manager integration tests
- full HexDNS plus step-ca end-to-end issuance

Do not claim `QA_FULL` for S13 without real cluster, cert-manager, HexDNS, and
step-ca acceptance evidence.
