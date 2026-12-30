---
title: Current observed-state worker runtime smoke
status: current-source runtime evidence
source_sha: ad69fd66093d094571ffea9730a77b64a98af55e
scope: Manager observed-state worker persistence and history from independent DNS-query targets
owner_role: QA Engineer
last_reviewed_sha: ad69fd66093d094571ffea9730a77b64a98af55e
last_reviewed_date: 2026-07-27
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/OBSERVED_STATE_HA_CURRENT_RUNTIME_EVIDENCE.md
related_requirements: GA-DNS-004;NFR-MAT-005
related_adrs: ADR-0028
---

# Current Observed-State Worker Runtime Smoke

## Result

`make lab-observed-state-worker-smoke` passed at committed source
`ad69fd66093d094571ffea9730a77b64a98af55e`.

The smoke started the HA PowerDNS primary and two secondaries, site A/B
authoritative VIP/resolver paths, Manager PostgreSQL, and Manager API. It first
created the Manager zone with the observed-state worker disabled, then restarted
Manager with the observed-state worker enabled and verified that the worker
persisted a DNS-observed artifact plus history entry through the public Manager
observed-state APIs.

## Runtime Facts

Transient artifacts before cleanup:

- Latest observed-state response:
  `.hexdns-lab/observed-state-worker/worker-observed-state.json`
  SHA-256 `4d5f4b165b656c89bbf39a892bb69da928ebf9b6debd30b80e3a1bfb21cdfbb9`
- History response:
  `.hexdns-lab/observed-state-worker/worker-observed-state-history.json`
  SHA-256 `cb5c94af1a59adbe5fbfed46f393620832781c1914136a2dfe49f62f64132f67`

Latest Manager-persisted observed-state facts:

- observed-state ID: `292df889-1d21-49bf-a593-04e95a6a3325`
- zone ID: `88cdf903-c738-4de5-b29d-6875bb3db39d`
- schemaVersion: `hexdns-observed-state-v1`
- zone: `corp.internal.`
- fqdn: `observed-worker-1785157970.corp.internal.`
- recordType: `A`
- expectedRRset: `10.20.4.98`
- expectedTTL: `300`
- convergenceState: `RRSET_CONVERGED`
- driftState: `NO_DRIFT`
- secondaryTransferState: `SECONDARIES_CONVERGED`
- dnsdistVipResult: `DNSDIST_VIP_OK`
- resolverResult: `RESOLVER_OK`
- failedObservations: none

The worker artifact retained seven DNS-query sources, all with `rcode=NOERROR`,
`rrsetState=MATCH`, `soaSerialState=MATCH`, and complete observed RRset
`10.20.4.98`:

- hidden-primary
- secondary-1
- secondary-2
- site-a-authoritative-vip
- site-b-authoritative-vip
- site-a-resolver
- site-b-resolver

The history response retained one newest entry and matched the latest artifact:
ID `292df889-1d21-49bf-a593-04e95a6a3325`, zone ID
`88cdf903-c738-4de5-b29d-6875bb3db39d`, FQDN
`observed-worker-1785157970.corp.internal.`, schema
`hexdns-observed-state-v1`, convergence `RRSET_CONVERGED`, and drift
`NO_DRIFT`.

## Cleanup

After preserving this evidence summary, `make lab-down` removed the run-owned
lab containers and `lab_lab` network. The remaining named volumes
`lab_manager-db-data`, `lab_pdns-db-data`, `lab_pdns-ha-primary-db-data`,
`lab_pdns-ha-secondary-db-data`, and `lab_pdns-ha-secondary-2-db-data` were
removed explicitly, and transient `.hexdns-lab` files were deleted.
Post-cleanup audits found no project-scoped lab/HexDNS containers, volumes or
images, and no audited transient workspace artifacts.

## Scope Limits

This is bounded same-daemon ARM64 Docker lab evidence. It proves Manager-worker
persistence and history for DNS-query observed-state evidence in the local lab;
it is not production observer infrastructure, production DNS/VIP convergence,
production PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`, independent
UAT, release, or GA evidence.
