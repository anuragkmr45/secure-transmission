# ACME DNS-01 Agent HA Current Runtime Evidence

Commit under test: `e9f9b66097ef9bd0501d4b26cf4337c594c3314a`.

Verification timestamp: `2026-07-28T07:16:08+05:30`.

Scope: B0018 Agent-fenced ACME DNS-01 publication and separated proof-chain refresh. This is bounded Docker lab evidence for the live Manager durable intent to signed desired state to real Agent poll-once to Unix-socket zone writer to HA PowerDNS secondaries and site gateway observation path. It is not production DNS/VIP evidence, not SecureCommKit certificate lifecycle automation, not clean-target T0398 evidence, and not UAT or GA.

## Runtime Result

Passed:

- `make lab-acme-dns01-agent-ha-smoke`

Observation artifact:

- `.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json`
- SHA-256: `7271e76a0c1a7b3eacfa2c198febb4d58a429d1721bbd441788257db75368f0a`

The smoke wrote schema `hexdns-live-acme-dns01-agent-writer-ha-v1` with classification `IMPLEMENTED_AND_RUNTIME_VERIFIED`.

Observed runtime facts:

- Zone: `acme-agent-1785203179.corp.internal.`
- Challenge FQDN: `_acme-challenge.app.acme-agent-1785203179.corp.internal.`
- Node ID: `92a71da6-f41f-4817-a0f8-bb33fda86e93`
- Present response retained `providerStatus=intent_recorded` and `intentStatus=requested`.
- Present Agent zone-writer status was `succeeded`.
- Present SOA serial was `2026072501`.
- Present TXT RRset was `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq`.
- Manager authoritative check target was `pdns-auth-ha-secondary`.
- Manager authoritative check returned `propagated=true`.
- Cleanup response retained `providerStatus=cleanup_intent_recorded`.
- Cleanup Agent zone-writer status was `succeeded`.
- Cleanup SOA serial was `2026072502`.
- Cleanup proof status was `cleanup_observed`.
- Direct authoritative TXT absence after cleanup was true.

HA observation:

- Transfer mode: `primary-notify-api-secondary-axfr`.
- Secondary 1 and secondary 2 both observed the present TXT RRset.
- Site A and Site B gateway paths both observed the present TXT RRset.
- Secondary 1 and secondary 2 both observed TXT absence after cleanup.
- Site A and Site B gateway paths both observed TXT absence after cleanup after natural cache expiry without restart.
- Present observed state ID: `ee4838aa-43b0-4f0c-8ed0-5597ffa86bc4`.
- Cleanup observed state ID: `044b6994-1b18-41d9-b4c7-20cb5bf260f8`.
- Present and cleanup observed-state history matched the newest retained artifact.

Observed-state artifact hashes:

- Present artifact SHA-256:
  `58367a284ca16dc9d0e306f3d3449bb140e5534eac97269e1d55f88aa66187f4`
- Present response SHA-256:
  `8e8c50967d368946e0a6d15e6c9e104e797f75dc0fc71401d716c3f7392cdafd`
- Present history SHA-256:
  `3723e2ab17adc3b676ad97bb3e7c86a697442b523b3956702b182cc059ba483e`
- Cleanup artifact SHA-256:
  `860c0af0c0f050b0e3b0db957b076a31d78d21bbc701e082bc649ee3eb1bf389`
- Cleanup response SHA-256:
  `7f7514f52ccc31fbe779f598c545aa7a2167f2254c5cc305868df997384902d2`
- Cleanup history SHA-256:
  `7a0e35a65ddd5d7449de4afbf9feee3c6c6d660870b8ff6ea53854357b51b11a`

The retained summary above is derived from the transient observation artifact
before cleanup. The artifact itself and generated observed-state JSON files were
deleted after the summary and SHA-256 were recorded.

## Cleanup

After the smoke, the project-scoped lab resources were removed:

- Lab containers removed: Manager, PowerDNS HA primary/secondary services, gateway services, Unbound services, and migration container for project `lab`.
- Lab network removed: `lab_lab`.
- Lab volumes removed:
  - `lab_manager-db-data`
  - `lab_pdns-db-data`
  - `lab_pdns-ha-primary-db-data`
  - `lab_pdns-ha-secondary-db-data`
  - `lab_pdns-ha-secondary-2-db-data`

Transient `.hexdns-lab` artifacts, including the generated HA transfer TSIG
secret and observed-state JSON files, were deleted after this summary was
retained. Post-cleanup audit found no project-scoped lab/HexDNS containers,
volumes or images, and no audited transient workspace artifacts.

## Remaining Gaps

- No production DNS/VIP or production observer evidence.
- No production PostgreSQL or production PowerDNS evidence.
- No SecureCommKit/HexShield certificate lifecycle automation evidence.
- No clean-target T0398, external acceptance, UAT, release, or GA evidence.
