# Zone Writer Live Current Runtime Evidence

Commit under test: `d870e2306cf54bf20f65290ecf7e3b8261d30349`.

Verification timestamp: `2026-07-28T07:00:20+05:30`.

Scope: B0011 Agent writer fencing and forward-recovery runtime refresh. This is bounded Docker lab evidence for the live `hexdns-zone-writer` against lab PowerDNS. It proves stale-writer rejection before serving-state change and read-only forward recovery after an injected post-apply gateway failure. It is not production PowerDNS proof, production split-brain proof across hosts, production VIP/observer proof, UAT, release, or GA evidence.

## Runtime Result

Passed:

- `make lab-zone-writer-live-smoke`

The smoke executed `go test ./cmd/hexdns-zone-writer -run TestZoneWriterLivePowerDNSRuntime -count=1 -v` inside Docker against live lab PowerDNS and validated both retained JSON observations.

## Stale Writer Rejection

Observation artifact:

- `.hexdns-lab/zone-writer-live/stale-writer-observation.json`
- SHA-256: `118b5bb336ecdb0bfc2c788e074c529661030521bbc8e8bf134a02cecb818ed5`

Observed facts:

- Schema: `hexdns-live-writer-stale-observation-v1`.
- Zone: `zw-1785202178755762044.corp.internal.`
- FQDN: `www.zw-1785202178755762044.corp.internal.`
- Stale writer result: `REJECTED_BEFORE_SERVING_STATE_CHANGE`.
- Rejected stale value: `10.20.30.99`.
- Served A RRset after rejection: `10.20.30.41`, `10.20.30.40`.
- Served TXT RRset after rejection: `token-value`.
- Observed SOA serial: `2026072402`.
- Observation source: `127.0.0.1:53`.

## Forward Recovery

Observation artifact:

- `.hexdns-lab/zone-writer-live/forward-recovery-observation.json`
- SHA-256: `1cc4605a4e612f433e8698cee8d0bc86c5876c0768c5e0fdebca50756bd4073b`

Observed facts:

- Schema: `hexdns-live-writer-forward-recovery-v1`.
- Zone: `zw-1785202178755762044.corp.internal.`
- FQDN: `www.zw-1785202178755762044.corp.internal.`
- Injected failure: `ErrGatewayUnavailableAfterApply`.
- Forward recovery result: `RECOVERED_BY_OBSERVATION_WITHOUT_GATEWAY_MUTATION`.
- Replace calls before recovery: `3`.
- Replace calls after recovery: `3`.
- Read calls before recovery: `10`.
- Read calls after recovery: `11`.
- Recovered SOA serial: `2026072405`.
- Served A RRset after recovery: `10.20.30.42`, `10.20.30.43`.
- Served TXT RRset after recovery: `forward-token-value`.
- Observation source: `127.0.0.1:53`.

## Strict Required Metadata Fail-Closed

Observation artifact:

- `.hexdns-lab/zone-writer-live/required-metadata-unsupported-observation.json`
- SHA-256: `a2a087d9e678100221907995b5000d6a08a2c0fc1a5ca653c2e572e9219db060`

Observed facts:

- Schema: `hexdns-live-writer-required-metadata-unsupported-v1`.
- Zone: `zw-strict-1785202178645559711.corp.internal.`
- FQDN: `www.zw-strict-1785202178645559711.corp.internal.`
- Strict rejection result: `REJECTED_BEFORE_SERVING_STATE_CHANGE`.
- PowerDNS metadata status: `422`.
- PowerDNS metadata error contained `Unsupported metadata kind`.
- Strict observed A/TXT answers after rejection: `[]` / `[]`.
- Strict observed SOA serial: `2026072401`.
- Observation source: `127.0.0.1:53`.

## Cleanup

After the smoke, the project-scoped lab resources were removed:

- Lab containers removed: `lab-pdns-auth-1`, `lab-pdns-db-1`.
- Lab network removed: `lab_lab`.
- Lab volume removed: `lab_pdns-db-data`.
- Transient `.hexdns-lab` artifacts removed after this committed evidence summary was retained.

Post-cleanup audit found no project-scoped lab/HexDNS containers, volumes or
images, and no audited transient workspace artifacts.

## Remaining Gaps

- No production PowerDNS compatibility or production split-brain proof across hosts.
- No production VIP/observer proof.
- No production PostgreSQL/PowerDNS deployment proof.
- No clean-target T0398, independent UAT, release, or GA evidence.
