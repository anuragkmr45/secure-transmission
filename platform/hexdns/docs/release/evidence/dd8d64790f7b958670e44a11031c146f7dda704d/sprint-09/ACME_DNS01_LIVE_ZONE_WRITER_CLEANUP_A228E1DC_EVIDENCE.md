---
title: ACME DNS-01 live zone-writer cleanup evidence
status: Review
owner: Security Engineer
---

# ACME DNS-01 Live Zone-Writer Cleanup

## Scope

This evidence covers a bounded live lab extension added after base commit
`a228e1dc`: the live PowerDNS zone-writer smoke now publishes an ACME-shaped
TXT RRset and then applies a cleanup delivery that removes only the challenge
value while retaining an explicit TXT sibling.

Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED` for the live lab
zone-writer gateway, PowerDNS API mutation, PowerDNS readback, and direct
hidden-primary DNS observation of the ACME-shaped cleanup RRset only.

Current-source rerun: `58cd4c3f`

## Verified Behavior

- The live smoke starts real lab `pdns-db` and `pdns-auth` services.
- The real Unix-socket writer gateway applies the initial complete SOA, NS, TXT
  and multi-value A RRsets to PowerDNS.
- Direct DNS queries to the live PowerDNS Authoritative listener first observe
  `_acme-challenge.<zone>` serving the ACME-shaped TXT value
  `[token-value]` at SOA serial `2026072402`.
- A later cleanup delivery advances the zone generation and SOA serial, sends a
  complete TXT RRset containing only `[manual-proof-sibling]`, and verifies
  PowerDNS readback through `agentwriter.VerifyReadback`.
- Direct DNS queries to the same hidden-primary listener observe
  `_acme-challenge.<zone>` serving only `[manual-proof-sibling]` at the advanced
  SOA serial before the existing forward-recovery drill begins.
- The same live smoke still proves stale-writer rejection and read-only
  forward recovery. The forward-recovery artifact now shows the extra cleanup
  mutation in its counters: `replaceCallsBeforeRecovery=3`,
  `replaceCallsAfterRecovery=3`, `readCallsBeforeRecovery=9`, and
  `readCallsAfterRecovery=10`.

## Verification

```text
docker run --rm -v "$PWD":/work -w /work/services/agent golang:1.22-alpine go test ./cmd/hexdns-zone-writer -run 'TestZoneWriterLivePowerDNSRuntime' -count=1 -v
make lab-zone-writer-live-smoke
```

The focused Dockerized test compiled and skipped without live PowerDNS
environment variables on 2026-07-24. `make lab-zone-writer-live-smoke` passed on
2026-07-24 against live lab `pdns-auth`.

`make lab-zone-writer-live-smoke` passed again at current source `58cd4c3f` on
2026-07-25 after recovery authority-marker hardening. The fresh live artifacts
record zone `zw-1784946310910312715.corp.internal.`, stale-writer result
`REJECTED_BEFORE_SERVING_STATE_CHANGE`, forward-recovery result
`RECOVERED_BY_OBSERVATION_WITHOUT_GATEWAY_MUTATION`, stale observation SOA
serial `2026072402`, and forward-recovery observation SOA serial `2026072405`.

Retained artifacts:

- `.hexdns-lab/zone-writer-live/stale-writer-observation.json`
- `.hexdns-lab/zone-writer-live/forward-recovery-observation.json`

Current-source artifact SHA-256:

- `stale-writer-observation.json`:
  `a628ed12330352119b4d839cc6a404cbf7d3286b51e9dabd3493a61411a55950`
- `forward-recovery-observation.json`:
  `02230a1917f964867de96215d863c84d910533b9bc73d37444f31f22a49e0fa0`

## Limitations

This is local live PowerDNS lab evidence for the zone-writer path and direct
hidden-primary DNS answers. It is not live Manager/Agent polling evidence, not
secondary or VIP convergence proof, not production PostgreSQL evidence, not an
independent production authoritative observer, not SecureCommKit/HexShield
certificate issuance or rotation automation, not UAT, and not GA evidence.
