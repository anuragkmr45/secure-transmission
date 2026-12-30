# HexDNS Secure Transmission Kubernetes Integration Package

Status: locally rendered implementation, production acceptance pending.

This package is a Kustomize base for the HexDNS components that are appropriate
to run in Kubernetes when integrating with Secure Transmission on separate
Proxmox virtual machines or clusters.

It does not replace `deploy/onprem/`. The four-VM Compose deployment remains the
development/UAT and on-prem pilot topology.

## Supported Placement

- Manager API: Kubernetes or VM.
- Admin Console/BFF: Kubernetes or VM, same management trust zone as Manager.
- Independent observer: Kubernetes or VM, read-only network access to approved
  authoritative and resolver DNS endpoints.
- Authoritative DNS, dnsdist and Unbound: dedicated Proxmox VMs or dedicated
  Kubernetes DNS nodes with stable node/VIP addresses, host networking, strict
  scheduling and explicit firewall policy.

Do not use an ephemeral ClusterIP as the site's only authoritative or recursive
DNS address.

## Required External Inputs

- Manager image digest.
- PostgreSQL endpoint and TLS settings.
- Manager serving certificate and private key from the approved site Public Key
  Infrastructure (PKI).
- Manager client Certificate Authority (CA) bundle for Secure Transmission mTLS.
- Snapshot-purpose Ed25519 signing key file and configured current/next public
  key IDs. Metadata-only `external` signing is fixture/demo only and production
  startup rejects it.
- A snapshot reader token file, reader identity restrictions, and approved
  client-certificate SHA-256 bindings.
- Secure Transmission worker source addresses or CIDRs.
- Approved DNS endpoint addresses for observer probes.

No secret values are embedded in this package.

## Required Network Flows

| Source | Destination | Port | Purpose |
|---|---|---:|---|
| Secure Transmission integration worker | HexDNS Manager ingress/VIP | 443/tcp | HTTPS/mTLS snapshot polling and Manager API commands |
| HexDNS Manager | Manager PostgreSQL | 5432/tcp | Control-plane state |
| HexDNS observer | authoritative and resolver DNS endpoints | 53/tcp, 53/udp | Independent DNS evidence |
| Agent/node-local writer | PowerDNS constrained writer path | site-specific | Fenced publication only |
| Clients/platform networks | dnsdist/Unbound stable VIPs | 53/tcp, 53/udp | DNS queries |

Secure Transmission must have no route to PowerDNS APIs, HexDNS databases, zone
files, private management sockets, TSIG secrets or signing keys.

## Render

```bash
kubectl kustomize deploy/kubernetes/secure-transmission-integration
```

Use an overlay to replace placeholders and pin immutable image digests before
deployment.

The base renders successfully with `kubectl kustomize`. This does not prove a
site load balancer, production CA/revocation, physical failure-domain
placement, production PostgreSQL HA/PITR, DNS VIP failover, or no-bypass. Those
items require target-site evidence and authorized approval.
