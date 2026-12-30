---
title: ACME DNS-01 live Agent HA secondary-2 observed-state evidence
status: Review
owner: Security Engineer
---

# ACME DNS-01 Live Agent HA Secondary-2 Observed-State Evidence

## Scope

This evidence covers the current worktree after commit `30aeac55`. It extends
the bounded local HA lab topology from one read-only PowerDNS secondary to two
read-only secondaries and updates the live ACME DNS-01 Agent writer and
observed-state smokes to require both secondaries.

Current-source rerun: `9dfe7ab4`

Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED` for local Docker lab
two-secondary HA transfer, failover, and observed-state persistence. This is
not production evidence.

## Verified Behavior

- The HA lab profile now includes `pdns-auth-ha-secondary-2` backed by its own
  isolated PostgreSQL service, `pdns-ha-secondary-2-db`.
- The primary notifies both secondary addresses, and the shared HA transfer
  helper configures TSIG, IXFR metadata, and `pdns_control retrieve` for both
  secondary databases.
- Site A and Site B Unbound configurations include the second secondary as an
  authoritative stub target.
- `make lab-zone-replication-smoke` passed with primary update
  `slice15-transfer-1784924778.corp.internal. A 10.20.4.99` replicated to both
  secondaries at SOA serial `2026060702`, then answered through hidden primary,
  both secondaries, both site resolvers, and both site dnsdist gateway paths.
- `make lab-tsig-transfer-smoke` passed: both secondaries received
  `repo.corp.internal. -> 10.20.4.11`, and no-key/wrong-key AXFR attempts did
  not expose zone records.
- `make lab-failover-smoke` passed after stopping hidden primary and
  `secondary-1`; Site A dnsdist still answered `repo.corp.internal. A
  10.20.4.11` through the transferred `secondary-2` path.
- `make lab-observed-state-smoke` passed with a nine-source
  `hexdns-observed-state-v1` artifact including `hidden-primary`,
  `secondary-1`, `secondary-2`, site A/B authoritative VIP UDP/TCP, and site
  A/B resolvers. The retained artifact recorded `CONVERGED`, `NONE`,
  `dnsdistVipResult=MATCHED`, `resolverResult=MATCHED`, and SOA serial
  `2026060703`.
- `make lab-observed-state-worker-smoke` passed with Manager-worker persisted
  observed state ID `d944c025-0e09-4222-86e0-6e4cc18d5ac7`, source set
  `hidden-primary`, `secondary-1`, `secondary-2`, site A/B authoritative VIP,
  and site A/B resolver. The artifact recorded `RRSET_CONVERGED`,
  `SOA_SERIAL_DIVERGED`, `DNSDIST_VIP_OK`, and `RESOLVER_OK`.
- `make lab-acme-dns01-agent-ha-smoke` passed with live Manager durable ACME
  DNS-01 intent, signed auth-primary desired state, real Agent poll-once,
  Unix-socket zone writer, HA PowerDNS mutation/readback, two-secondary AXFR,
  dnsdist gateway observation, Manager authoritative check, and Manager
  observed-state API/store/history persistence.

## ACME Observed-State Details

Retained ACME HA artifact:
`.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json`

- Current-source rerun SHA-256:
  `7633a94bc709dd63ee22bddacf7e0a352a311ee29ed3bcf176f9374ebfae56cf`
- Zone: `acme-agent-1784945675.corp.internal.`
- Present SOA serial: `2026072501`
- Cleanup SOA serial: `2026072502`
- Present observed-state ID: `1d09033e-a3bd-40e0-9024-5bf4f31b8f74`
- Cleanup observed-state ID: `59a0869a-fb1a-4bb8-af81-3ca44d123233`
- Present and cleanup history match flags: `true`
- Present observed-state sources: `hidden-primary`, `secondary-1`,
  `secondary-2`, `site-a-authoritative-vip-udp`,
  `site-a-authoritative-vip-tcp`, `site-b-authoritative-vip-udp`, and
  `site-b-authoritative-vip-tcp`
- Present state: `CONVERGED`, `NONE`, `MATCHED`
- Cleanup observed-state sources: same seven sources
- Cleanup state: `RRSET_CONVERGED_SERIAL_DIVERGED`,
  `SOA_SERIAL_DIVERGED`, `MATCHED_RRSET_SERIAL_DIVERGED`

The cleanup artifact keeps the SOA serial divergence visible even though the
TXT RRset absence matched everywhere.

## Verification

```text
bash -n scripts/dev/lib/lab-ha-transfer.sh scripts/dev/lab-acme-dns01-agent-writer-smoke.sh scripts/dev/lab-observed-state-smoke.sh scripts/dev/lab-observed-state-worker-smoke.sh scripts/dev/lab-ha-smoke.sh scripts/dev/lab-zone-replication-smoke.sh scripts/dev/lab-tsig-transfer-smoke.sh scripts/dev/lab-failover-smoke.sh
python3 scripts/quality/check_compose.py
make lab-zone-replication-smoke
make lab-acme-dns01-agent-ha-smoke
make lab-observed-state-smoke
make lab-observed-state-worker-smoke
make lab-tsig-transfer-smoke
make lab-failover-smoke
make lab-ha-smoke
make lab-acme-dns01-agent-writer-smoke
make contract-check-strict
make fmt-check
make secret-scan
git diff --check
```

All listed commands passed on 2026-07-25.
`make lab-acme-dns01-agent-ha-smoke` was rerun successfully at current source
`9dfe7ab4` on 2026-07-25 after strict PowerDNS writer SOA-advance hardening and
the ACME Agent writer current-source evidence update.

## Retained Artifacts

- `.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json`
- `.hexdns-lab/acme-dns01-agent-writer-ha/observed-state-present-response.json`
- `.hexdns-lab/acme-dns01-agent-writer-ha/observed-state-cleanup-response.json`
- `.hexdns-lab/observed-state/observed-state.json`
- `.hexdns-lab/observed-state-worker/worker-observed-state.json`
- `.hexdns-lab/observed-state-worker/worker-observed-state-history.json`
- `.hexdns-lab/acme-dns01-agent-writer/smoke-observation.json`

## Limitations

This remains a local Docker lab proof. It does not prove production PowerDNS,
production PostgreSQL, production dnsdist/VIP behavior, production TSIG custody
or rotation, production dynamic-zone lifecycle, production independent observer
deployment, SecureCommKit/HexShield certificate lifecycle automation, UAT,
release, or GA. The lab still uses delayed secondary startup for dynamic
per-run ACME zones and a local dnsdist/Unbound topology; the evidence should
not be treated as production convergence proof.
