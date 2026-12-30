# UAT Guide

Version: `0.22.0-rc3`

## Prerequisites

- Docker and Docker Compose available.
- Node/npm available for frontend build.
- No generated bundle or support archive should be committed.

## UAT Flow

1. Run static validation:

   ```bash
   HEXDNS_RC_VALIDATE_MODE=static make rc-validate
   ```

2. Run full validation:

   ```bash
   make rc-validate
   ```

3. Generate the RC bundle:

   ```bash
   make rc-bundle
   ```

4. Run the demo smoke:

   ```bash
   make rc-demo-smoke
   ```

5. Run browser E2E certification before human UAT:

   ```bash
   make lab-e2e-smoke
   ```

## Functional Scenarios

- Login and current actor lookup work in API mode.
- Overview, zones, records, workflows, nodes, topology, backup/support, audit, security/compliance, and observability pages load real Manager data.
- Internal DNS resolves through the lab path.
- Unknown external recursion remains refused or blocked.
- Workflow DNS mutation requires approval and idempotent execution.
- Rollback path works for supported record changes.
- Agent enrollment, signed desired-state handling, and health-gated apply smokes pass.
- HA/TSIG/replication smokes pass.
- Backup, restore-plan, support bundle, and redaction scans pass.

## Evidence To Capture

- Command output for each gate.
- Screenshot or terminal log of the Admin Console in API mode.
- RC bundle path and verification output.
- Known limitation acknowledgement from UAT owner.
- Playwright E2E result summary for API mode, mock mode, role visibility, and critical journeys.
