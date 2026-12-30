---
last_reviewed_sha: f261e58adce80be740ef7bc827d95a596b8a5a18
---

# Docker-first CI evidence at `f261e58`

## Verified from the current run

`make ci` reached the security phase after passing documentation, tracker,
traceability, validator self-tests (`141/141`), OpenAPI route parity
(`191/191`), version consistency (`13/13`), and Compose rendering (`11/11`).
The full Dockerized Manager and Agent suites also pass independently at this
source through:

```text
make test-manager test-agent fmt-check contract-check-strict
```

Manager and Agent Go package tests passed, formatting passed, and the Compose
validator reported the existing non-strict runtime-hardening baseline of 364
findings with zero validation errors.

## Environment limitation

The CI run stopped before the security smoke assertions could execute because
Docker rejected the run-owned network with:

```text
invalid pool request: Pool overlaps with other one on this address space
```

The active `lab_lab` Compose network owns `172.28.53.0/24` and has four running
containers. It is not repository-owned by the run and was not removed. No
security result is overclaimed, and no subnet or assertion was changed to
force a pass.

## Not proven by this run

This run does not prove the security-hardening, audit, compliance, identity,
secret-scan, DNS regression, scheduler, broad browser UAT, clean-target
`HDNS-T0398`, independent egress, production PKI/certificate lifecycle,
Agent-only PowerDNS publication, failover/PITR, release provenance, or GA.
The previously retained same-daemon frontend-quality evidence remains valid
for its narrower scope.
