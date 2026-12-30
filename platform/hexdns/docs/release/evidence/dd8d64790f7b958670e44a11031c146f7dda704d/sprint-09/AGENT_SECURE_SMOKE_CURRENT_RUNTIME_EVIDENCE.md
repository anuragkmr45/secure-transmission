---
title: Current Agent secure reconciliation runtime smoke
status: current-source runtime evidence
source_sha: 06fc169371b7e401ad9bae690db9412042f02402
scope: Agent enrollment, pinned desired-state signing key, sanitized dead-letter retry, node-authenticated lease renewal, expiry/fence behavior, and health-gated reporting
owner_role: QA Engineer
last_reviewed_sha: 06fc169371b7e401ad9bae690db9412042f02402
last_reviewed_date: 2026-07-28
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/AGENT_SECURE_SMOKE_CURRENT_3904356_EVIDENCE.md
related_requirements: GA-DNS-004;NFR-SEC-007
related_adrs: ADR-0023;ADR-0028
---

# Current Agent secure reconciliation runtime smoke

## Result

The supported sequence `make lab-up`, `make lab-agent-secure-smoke`, and
`make lab-down` passed at committed source
`06fc169371b7e401ad9bae690db9412042f02402`.

The smoke ran Manager migrations, started the Manager API with a dev-local CA
and desired-state signing, pinned the Manager desired-state verification key for
the Agent, enrolled node `5788da72-72d4-40d8-ac40-9f8a26ec32f7`, exercised
sanitized dead-letter inventory and controlled retry, renewed a
node-authenticated desired-state lease, and verified/reported desired config
`slice9-secure-agent-1785202488` through the health gate.

## Evidence

Evidence:

- `make lab-up` created the run-owned lab network, Manager/PostgreSQL,
  PowerDNS/PostgreSQL, Unbound and dnsdist services required by the smoke.
- `make lab-agent-secure-smoke` completed with:
  - `lab-agent-secure-smoke: agent enrolled node 5788da72-72d4-40d8-ac40-9f8a26ec32f7 with cert fingerprint E59AE12E89164891BB7C60D86598021918CB4B6D9D82C455AC05DA9CF15B9853`
  - `lab-agent-secure-smoke: exercising sanitized dead-letter inventory and controlled retry`
  - `lab-agent-secure-smoke: exercising node-authenticated desired-state lease renewal`
  - `lab-agent-secure-smoke: desired config slice9-secure-agent-1785202488 verified, health-gated, and reported`
  - `lab-agent-secure-smoke: PASS`
- `scripts/dev/lab-agent-secure-smoke.sh` is the runtime driver for Manager
  migration, dev-local CA/signing bootstrap, Agent enrollment, signed-state key
  pinning, dead-letter retry, lease renewal, stale/expired result handling, and
  health-gated reporting.
- `make lab-down` removed the run-owned lab containers and network.
- `docker volume rm lab_manager-db-data lab_pdns-db-data` removed the remaining
  project-scoped lab data volumes after the smoke.
- Post-cleanup Docker audits found no project-scoped lab/HexDNS containers,
  volumes or images, and the filesystem artifact scan found no `.hexdns-lab`,
  `.pytest_cache`, `__pycache__`, `dist`, `build`, temporary, or test-binary
  leftovers within the audited workspace depth.

## Scope limits

This is bounded same-daemon ARM64 Docker lab evidence. It proves the current
lab secure-Agent reconciliation smoke at the reviewed source; it does not prove
production mTLS reconnect, CA rollover, revocation distribution,
signing-key custody/rotation ceremony, workload or application certificate
lifecycle, renewable PowerDNS writer fencing, independent DNS observation,
multi-replica continuity, independent UAT, release, or GA acceptance. Workload
certificate lifecycle remains owned by SecureCommKit, HexShield, or the approved
site-PKI trust plane; Agent certificate renewal is node-identity maintenance
only.
