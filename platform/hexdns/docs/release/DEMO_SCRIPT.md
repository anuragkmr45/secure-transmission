# Demo Script

Version: `0.22.0-rc3`

## 1. Product Positioning

HexDNS Airgap is an on-prem DNS operations platform for controlled internal zones, workflow-governed changes, node-agent desired state, HA topology planning, and air-gapped operations.

## 2. Start With System Health

Run:

```bash
make rc-demo-smoke
```

Show:

- Manager readiness.
- DNS lab resolution.
- External recursion refused or blocked.
- Observability and support-bundle checks.
- Frontend API-mode build/fullstack check.

## 3. Operator Workflow

Demonstrate:

- Login.
- Zone/record visibility.
- Change request submission, approval, execution, and rollback.
- Audit and compliance summaries.

## 4. Agent And HA Story

Explain:

- Agent enrollment and signed desired state.
- Health-gated config apply.
- Hidden-primary/secondary topology.
- TSIG-secured AXFR lab proof.
- HA deployment validation and dry-run runbooks.

## 5. Packaging And UAT

Generate:

```bash
make rc-bundle
```

Show:

- Bundle manifest and checksums.
- Dry-run installer model.
- Known limitations and next production gates.
