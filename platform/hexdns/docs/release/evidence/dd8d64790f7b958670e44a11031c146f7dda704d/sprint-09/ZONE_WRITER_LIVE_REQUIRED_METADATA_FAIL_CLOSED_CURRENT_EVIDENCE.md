# Zone Writer Live Required Metadata Fail-Closed Evidence

Date: 2026-07-28

Source commit: `d870e2306cf54bf20f65290ecf7e3b8261d30349`

## Scope

This slice extends the live lab PowerDNS zone-writer smoke with a strict native metadata negative case. The live PowerDNS image used by `deploy/lab/docker-compose.yml` returns HTTP 422 for the custom `HEXDNS-WRITER-FENCE` metadata kind. With `HEXDNS_ZONE_WRITER_REQUIRE_POWERDNS_AUTHORITY_METADATA=true`, the Unix-socket zone-writer rejects the request before applying any RRset mutation.

The same smoke still runs the existing non-strict authority-marker path for local lab compatibility, including stale-writer rejection and forward recovery through direct hidden-primary DNS observations.

This is bounded Docker lab evidence. It proves fail-closed behavior when this live PowerDNS build does not support the required custom native metadata kind. It is not production PowerDNS compatibility proof, a PowerDNS-native renewable compare-and-swap lease, split-brain-proof authority-token evidence across hosts, production VIP/observer proof, independent UAT, release, or GA evidence.

## Reviewed Files

| Path | SHA-256 |
| --- | --- |
| `services/agent/cmd/hexdns-zone-writer/main_test.go` | `0de4627758724f6d030ecc0d089dca9bb971278f66c070ba827c142e3a6ad32c` |
| `scripts/dev/lab-zone-writer-live-smoke.sh` | `c6ac74c68daf35fd1f851c49c98092a358a9a3630209ccc19c52ceffd3d172e2` |

## Live Lab Result

`make lab-zone-writer-live-smoke` passed at source `d870e2306cf54bf20f65290ecf7e3b8261d30349`.

Retained runtime facts from the smoke:

- Required-metadata unsupported observation schema: `hexdns-live-writer-required-metadata-unsupported-v1`
- Strict zone: `zw-strict-1785202178645559711.corp.internal.`
- Strict rejection result: `REJECTED_BEFORE_SERVING_STATE_CHANGE`
- PowerDNS metadata status: `422`
- PowerDNS metadata error contained `Unsupported metadata kind`
- Strict observed A/TXT answers after rejection: `[]` / `[]`
- Strict observed SOA serials after rejection: `[2026072401]`
- Stale-writer observation schema: `hexdns-live-writer-stale-observation-v1`
- Stale-writer observed A RRset: `[10.20.30.40, 10.20.30.41]`
- Stale-writer observed TXT RRset: `[token-value]`
- Stale-writer zone: `zw-1785202178755762044.corp.internal.`
- Stale-writer observed SOA serials: `[2026072402]`
- Forward-recovery observation schema: `hexdns-live-writer-forward-recovery-v1`
- Forward-recovery result: `RECOVERED_BY_OBSERVATION_WITHOUT_GATEWAY_MUTATION`
- Forward-recovery observed A RRset: `[10.20.30.42, 10.20.30.43]`
- Forward-recovery observed TXT RRset: `[forward-token-value]`
- Forward-recovery zone: `zw-1785202178755762044.corp.internal.`
- Forward-recovery observed SOA serials: `[2026072405]`

## Verification

Passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-zone-writer -run 'TestLoadConfigEnablesAuthorityMarkerByDefault|TestZoneWriterLivePowerDNSRuntime' -count=1 -v
make lab-zone-writer-live-smoke
make test-agent
python3 scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make secret-scan
git diff --check
```

Cleanup performed before the source commit:

```text
docker compose -f deploy/lab/docker-compose.yml down --remove-orphans
docker volume rm lab_pdns-db-data
python3 scoped removal of .hexdns-lab
```

Post-cleanup audit found no project-scoped HexDNS/lab containers, volumes, images, `.hexdns-lab` artifacts, Python caches, `coverage.out`, or `tmp` directories.

## Remaining Gates

`HDNS-B0011` remains In Progress. Remaining evidence still includes production PowerDNS/PostgreSQL compatibility for any required metadata strategy, PowerDNS-native renewable compare-and-swap lease semantics, split-brain-proof authority-token proof across hosts, production VIP/independent observer evidence, clean-target `HDNS-T0398`, independent UAT, release, and GA.
