# HA Topology

Slice 14 adds the foundation for modeling a production-style DNS topology:

- Hidden primary authoritative DNS is represented as an authoritative cluster primary that is not client-facing.
- Authoritative secondaries are modeled as cluster members and replication targets.
- Resolver pools represent site-local Unbound nodes with strict air-gap resolver policy.
- Edge pools represent dnsdist nodes that forward clients to resolver pools.
- Zone replication policies describe source and targets and reference redacted TSIG key metadata.
- Site health summarizes node status, resolver pools, edge pools, authoritative nodes, and heartbeat age.

Topology apply is disabled by default:

```bash
HEXDNS_ENABLE_TOPOLOGY_APPLY=false
```

When enabled in lab/dev, topology apply writes Manager desired state for affected nodes. It does not restart DNS engines directly.

## Lab Ports

The HA lab profile uses high loopback ports:

- Site A dnsdist: `127.0.0.1:1153`
- Site A Unbound: `127.0.0.1:1154`
- HA primary PowerDNS: `127.0.0.1:1155`
- Site B dnsdist: `127.0.0.1:1253`
- Site B Unbound: `127.0.0.1:1254`
- HA secondary PowerDNS: `127.0.0.1:1255`

Run:

```bash
make lab-ha-smoke
make lab-zone-replication-smoke
make lab-tsig-transfer-smoke
make lab-failover-smoke
make lab-ixfr-smoke
```

Slice 16 adds dry-run HA planning examples:

- `examples/topology/single-site-ha.yaml`
- `examples/topology/two-site-ha.yaml`
- `examples/topology/hidden-primary-secondary.yaml`

Slice 17 adds production inventory examples and validation gates:

- `examples/topology/production-single-site-ha.yaml`
- `examples/topology/production-two-site-ha.yaml`
- `examples/topology/production-hidden-primary.yaml`
- `examples/topology/production-upgrade-scenario.yaml`

Run:

```bash
make lab-production-ha-validation-smoke
make lab-deployment-plan-smoke
make lab-ha-runbook-smoke
make installer-ha-acceptance-smoke
```

Production topology apply remains blocked unless an accepted deployment plan is supplied and explicit production topology apply configuration is enabled.

## Limitations

- The HA lab uses isolated PowerDNS primary and secondary databases. The secondary receives `corp.internal.` through PowerDNS AXFR using runtime TSIG metadata.
- IXFR metadata is rendered/configured where practical. `make lab-ixfr-smoke` reports `IXFR_PROVEN` or `IXFR_NOT_PROVEN_DOCUMENTED`.
- TSIG secrets are redacted everywhere except required engine config paths. Slice 16 adds file-key encryption-at-rest foundations, but production KMS/HSM custody remains open.
- Anycast, VRRP/keepalived, multi-Manager HA, and automated production installer orchestration are deferred.
- Slice 17 adds validation, planning, simulation, and dry-run runbooks only. It does not perform remote production orchestration.
