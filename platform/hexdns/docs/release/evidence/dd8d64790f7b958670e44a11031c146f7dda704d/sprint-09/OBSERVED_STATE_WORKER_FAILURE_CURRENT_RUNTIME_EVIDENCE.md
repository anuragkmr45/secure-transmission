---
title: Current observed-state worker failed-target runtime smoke
status: current-source runtime evidence
source_sha: 641597039aea4f5423bb3e286803071d5ae99dd3
scope: Manager observed-state worker failed-target classification, persistence, and history from independent DNS-query targets
owner_role: QA Engineer
last_reviewed_sha: 641597039aea4f5423bb3e286803071d5ae99dd3
last_reviewed_date: 2026-07-27
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/OBSERVED_STATE_WORKER_CURRENT_RUNTIME_EVIDENCE.md
related_requirements: GA-DNS-004;NFR-MAT-005
related_adrs: ADR-0028
---

# Current Observed-State Worker Failed-Target Runtime Smoke

## Result

`make lab-observed-state-worker-failure-smoke` passed at committed source
`641597039aea4f5423bb3e286803071d5ae99dd3`.

The smoke starts the same HA PowerDNS, site VIP/resolver, Manager PostgreSQL,
and Manager API topology as the successful worker smoke, but enables an
intentionally unreachable authoritative VIP target. The Manager observed-state
worker persisted a DNS-observed artifact and matching history entry that did
not claim convergence when the configured target failed.

## Runtime Facts

Transient artifacts before cleanup:

- Latest observed-state response:
  `.hexdns-lab/observed-state-worker-failure/worker-observed-state.json`
  SHA-256 `e739a65580ed7e3565e3d13ffb631b981b5ef53912aacc6d015d79dc71f4a863`
- History response:
  `.hexdns-lab/observed-state-worker-failure/worker-observed-state-history.json`
  SHA-256 `c58da3560015af4b3a1fa195e697367d874341d50ad472a110ef54450e5f0f53`

Latest Manager-persisted observed-state facts:

- observed-state ID: `b6621105-e0c5-47a6-a12b-0aa9ad26bf7e`
- zone ID: `be9d44ce-c652-4716-80cd-b8aba93d4091`
- schemaVersion: `hexdns-observed-state-v1`
- zone: `corp.internal.`
- fqdn: `observed-worker-1785158329.corp.internal.`
- recordType: `A`
- expectedRRset: `10.20.4.98`
- expectedTTL: `300`
- convergenceState: `RRSET_OBSERVATION_INCOMPLETE`
- driftState: `NO_DRIFT`
- secondaryTransferState: `SECONDARIES_CONVERGED`
- dnsdistVipResult: `VIP_OBSERVATION_FAILED`
- resolverResult: `RESOLVER_OK`
- failed source: `site-a-authoritative-vip-failed`

The successful DNS-query observations were retained for hidden primary,
secondary 1, secondary 2, site A authoritative VIP, site B authoritative VIP,
site A resolver, and site B resolver. The failed observation was retained as an
authoritative VIP TCP probe to `127.0.0.1:9` with connection refused, bound to
the same zone ID, FQDN, and record type.

The history response retained one newest entry and matched the latest artifact:
ID `b6621105-e0c5-47a6-a12b-0aa9ad26bf7e`, zone ID
`be9d44ce-c652-4716-80cd-b8aba93d4091`, FQDN
`observed-worker-1785158329.corp.internal.`, schema
`hexdns-observed-state-v1`, convergence `RRSET_OBSERVATION_INCOMPLETE`, drift
`NO_DRIFT`, dnsdist/VIP result `VIP_OBSERVATION_FAILED`, and failed source
`site-a-authoritative-vip-failed`.

## Cleanup

After preserving this evidence summary, `make lab-down` removed the run-owned
lab containers and `lab_lab` network. The remaining named volumes
`lab_manager-db-data`, `lab_pdns-db-data`, `lab_pdns-ha-primary-db-data`,
`lab_pdns-ha-secondary-db-data`, and `lab_pdns-ha-secondary-2-db-data` were
removed explicitly, and transient `.hexdns-lab` files were deleted.
Post-cleanup audits found no project-scoped lab/HexDNS containers, volumes or
images, and no audited transient workspace artifacts.

## Scope Limits

This is bounded same-daemon ARM64 Docker lab evidence. It proves that the
Manager observed-state worker preserves failed-target evidence and does not
overclaim convergence when a configured authoritative VIP target is unreachable;
it is not production observer infrastructure, production DNS/VIP convergence,
production PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`, independent
UAT, release, or GA evidence.
