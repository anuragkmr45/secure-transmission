# ADR 0002: Lab DNS Data Plane and PowerDNS Provider Boundary

## Status

Accepted for Slice 4.

## Context

HexDNS Airgap must prove the real DNS stack before approval workflow, agent rollout, installer, or production hardening work. The required lab path is:

```text
client -> dnsdist -> Unbound -> PowerDNS Authoritative -> PostgreSQL
```

Manager API is a control-plane service. It is not in the DNS query path and ordinary Manager CRUD must not automatically mutate DNS engines.

## Decision

- Use Docker Compose under `deploy/lab` to run PostgreSQL, PowerDNS Authoritative, Unbound, dnsdist, and optional profiled Manager API services.
- Use high host ports bound to `127.0.0.1`:
  - PowerDNS DNS: `5300`
  - Unbound DNS: `5301`
  - dnsdist DNS: `5302`
  - PowerDNS API: `8081`
  - dnsdist web placeholder: `8083`
  - Manager API profile service: `18080`
- Use a deterministic Compose subnet so internal forwarding is explicit:
  - PowerDNS Authoritative: `172.28.53.10`
  - Unbound: `172.28.53.20`
  - dnsdist: `172.28.53.30`
- Configure Unbound to stub `corp.internal.` to PowerDNS and refuse names outside configured internal zones. The lab uses REFUSED for unknown public names.
- Complete the Manager PowerDNS provider for explicit provider actions: health, list, export, create/delete zone, and record-set upsert/delete.
- Keep normal Manager zone/record CRUD as desired-state mutations only. DNS engine mutation remains behind `/api/v1/dns/plan` and `/api/v1/dns/apply`.

## Consequences

- `make lab-dns-smoke` is the source of truth for lab DNS proof. The product must not claim data-plane behavior that this smoke test does not prove.
- The lab avoids privileged host port 53 and does not expose DNS listeners on the LAN.
- Resolver caches can retain recently applied records until TTL expiry, so provider delete proof checks PowerDNS authoritative data directly.
- PowerDNS provider apply is lab-proven, but production rollout still needs approval workflow, RBAC enforcement, rollback execution, node health checks, and operational runbooks.

## Deferred

- Hidden-primary/secondary transfer and TSIG.
- DNSSEC signing and rollover workflows.
- DoT, DoH, and DoQ listeners.
- mTLS enrollment and desired-state polling for agents.
- Production image mirroring, offline bundle layout, and hardening.
