---
title: Current HexShield Agent HA runtime smoke
status: current-source runtime evidence
source_sha: 2043077eb5d636ca79c005042532ecf9f3e96478
scope: HexShield application-record publication through Agent writer with ACME DNS-01 shared lane, HA PowerDNS secondaries, site gateways, observed-state history, and authoritative verification
owner_role: QA Engineer
last_reviewed_sha: 2043077eb5d636ca79c005042532ecf9f3e96478
last_reviewed_date: 2026-07-28
supersedes: docs/release/evidence/dd8d64790f7b958670e44a11031c146f7dda704d/sprint-09/HEXSHIELD_SOA_OBSERVED_GENERATION_CURRENT_EVIDENCE.md
related_requirements: GA-DNS-004;FRD-MAT-005;NFR-MAT-005
related_adrs: ADR-0023;ADR-0028
---

# Current HexShield Agent HA runtime smoke

## Result

`make lab-hexshield-agent-ha-smoke` passed at committed source
`2043077eb5d636ca79c005042532ecf9f3e96478`.

The smoke ran the live Manager durable-intent path, signed desired-state
delivery, real `hexdns-agent poll-once`, Unix-socket `hexdns-zone-writer`, HA
PowerDNS hidden-primary mutation/readback, primary NOTIFY plus AXFR to both
secondaries, direct site A/B gateway DNS observation, and HexShield
application-record authoritative verification.

The retained smoke observation was written to the transient path
`.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json` with SHA-256
`1e86d1bb873a7014682e22b54e81c5a34e0c7cf010596147876ff949b0d3af29`.

## Runtime Facts

Observation summary:

- Schema: `hexdns-live-acme-dns01-agent-writer-ha-v1`
- Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED`
- Zone: `acme-agent-1785203575.corp.internal.`
- Agent node: `17432306-fbb5-4c09-a769-f9b7f74832fa`
- ACME DNS-01 present: providerStatus `intent_recorded`, intentStatus
  `requested`, zoneWriterStatus `succeeded`, SOA serial `2026072501`,
  Manager authoritative-check target `pdns-auth-ha-secondary`,
  propagated `true`
- ACME DNS-01 cleanup: providerStatus `cleanup_intent_recorded`,
  zoneWriterStatus `succeeded`, SOA serial `2026072502`,
  cleanupProofStatus `cleanup_observed`, direct authoritative TXT absent
  `true`
- HA DNS-01 observation: transfer mode `primary-notify-api-secondary-axfr`,
  present TXT observed on secondary 1, secondary 2, site A gateway and site B
  gateway; cleanup absence observed on the same paths after natural cache
  expiry; present observed-state ID
  `0fe750a4-ccbc-48fe-8df3-390e3ef5c3b7`; cleanup observed-state ID
  `1103b247-cd30-4110-acc9-b1f1e08e862d`; both newest history records
  matched
- HexShield application record:
  - FQDN `hexshield-app.acme-agent-1785203575.corp.internal.`
  - changeId `9a22fb35-37d5-48e9-9f39-2aac41d9a945`
  - requestDeliveryStatus `desired_state_recorded`
  - requestAgentStatus `pending_agent_delivery`
  - requestAppliedStatus `not_applied`
  - zoneWriterStatus `succeeded`
  - observed SOA serial `2026072503`
  - observedStateId `a444fd8b-8a78-4e5c-ac6e-73accc4c822b`
  - retainedBindingReadback `true`
  - authoritativeVerification `observed`
  - authoritativeVerificationFilterMode `retained-binding-no-query`
  - hidden primary, secondary 1, secondary 2, site A gateway and site B
    gateway all observed A records `10.20.60.81` and `10.20.60.82`

Supporting transient artifact hashes before cleanup:

- `hexshield-authoritative-verification.json`:
  `2ad6f7cfb3caf46af7d7df0b98d93261c4117b24d70094170b49b3347833b9ae`
- `hexshield-observed-state-artifact.json`:
  `dc261904de3ceb46c44239732b4822ee93b5910814e9aa0bb950fc41c18245b7`
- `hexshield-observed-state-response.json`:
  `72bffc211face9c58fbff78223c31b2637506ec1d27909327acb787890e3eae8`
- `observed-state-present-artifact.json`:
  `4348dd75db4744a66fe62bd8a7dda0dd45c3b4d453cbd8a8ba884dce25cd0e7d`
- `observed-state-present-history.json`:
  `188574da793ce3728c4d9f1a63361e394105a29ad804fad37b72cee08448879f`
- `observed-state-cleanup-artifact.json`:
  `1e826c9003bb42e6f087c596930b720e0bbc27282a5f9293577360e005646fa9`
- `observed-state-cleanup-history.json`:
  `62b6e207cf1bcf325d3e14e00b0154a354d2c9cd3b32f7b746f48e6e7513923c`
- `observed-state-present-response.json`:
  `d492927633f7e564486b98d7446fae0572b66d25bde37cc2a7578d75886a170a`
- `observed-state-cleanup-response.json`:
  `c166c18ca947d0e905b960af102250aa6d59001e847d317c0267d5cdbf196ebb`

## Cleanup

After preserving this evidence summary, cleanup removed the run-owned lab
containers and network via `make lab-down`, removed named volumes
`lab_manager-db-data`, `lab_pdns-db-data`, `lab_pdns-ha-primary-db-data`,
`lab_pdns-ha-secondary-db-data`, and `lab_pdns-ha-secondary-2-db-data`, and
deleted transient `.hexdns-lab` artifacts. Post-cleanup Docker audits found no
project-scoped lab/HexDNS containers, volumes or images, and no audited
transient workspace artifacts.

## Scope Limits

This is bounded same-daemon ARM64 Docker lab evidence. It does not prove
production DNS/VIP convergence, production PostgreSQL/PowerDNS behavior,
production TSIG custody/rotation, production HexShield consumer acceptance,
SecureCommKit certificate lifecycle automation, clean-target `HDNS-T0398`,
independent UAT, release, or GA.
