# ADR 0015: Production HA Deployment Validation

## Status

Accepted for Slice 17.

## Context

The HA lab now models hidden-primary authoritative DNS, secondaries, resolver pools, dnsdist edge pools, TSIG transfer, replication health, IXFR proof reporting, and HA installer dry-run plans. Operators still need a production-safe way to validate an inventory, generate rollout waves, simulate the plan, and prove acceptance gates before any topology desired state is promoted.

## Decision

Slice 17 adds a production HA deployment validation and planning layer. It does not execute remote orchestration. It produces:

- production inventory examples under `examples/topology/`
- a validation engine for production topology, security, operations, backup, support, acceptance, and rollback gates
- Manager deployment profile and deployment plan APIs
- rollout waves that upgrade or promote authoritative secondaries, resolvers, edges, and hidden primary in a controlled order
- reverse-wave rollback plans based on last-known-good config
- dry-run executable HA runbook scripts
- installer HA acceptance hooks

Production topology apply remains blocked by default. When enabled, production mode requires a validated and accepted deployment plan before Manager writes topology-derived desired state to nodes.

## Safety Rules

- Generated plans contain no raw TSIG secrets, tokens, private keys, signing keys, or credentials.
- The scripts are dry-run by default and write JSON artifacts under ignored work directories.
- Real service reload, direct DNS apply, workflow execution/rollback, restore execution, and topology apply remain disabled by default.
- Topology apply writes Manager desired state only; agents still handle render/apply/reload through their own guarded flow.

## Known Limitations

- No remote orchestration, package installation, BGP anycast, VRRP, DNSSEC, DoT, DoH, or DoQ is implemented.
- Production HA validation is intentionally conservative and may require customer policy tuning before GA.
- Acceptance gates are recorded and simulated; a final production cutover approval workflow remains future work.
