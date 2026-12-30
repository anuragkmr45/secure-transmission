# Topology Support Summary Redaction Guard Evidence

Source commit: `6d698786ecf58d0100f563334e800654562097fb`

HexShield candidate SHA-256: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Behavior

Support bundle generation now writes a bounded topology projection to `summary/topology.json` instead of the raw retained topology snapshot.

The projection preserves aggregate operational topology facts including site/node counts, production-site and network-CIDR counts, allow-listed site/node status counts, node role counts, client-facing and hidden-primary node counts, authoritative/resolver/edge pool counts, member/backend/trusted-CIDR counts, replication policy/status counts, TSIG key counts, failover event counts, and health status counts. It drops retained site names, locations, raw network CIDRs, node hostnames, node sites, management IPs, cluster/pool names, zone names, member addresses, auth servers, trusted CIDR values, backend values, TSIG key rows, failover event rows, and raw health rows before they can enter generated support archives.

## Verification

- Expected-red focused Dockerized regression failed before implementation because generated `summary/topology.json` exposed the retained raw topology tree including `sites`, `nodes`, site names/locations/network CIDRs, node hostnames/management IPs, cluster zone names, member addresses, resolver auth servers, trusted CIDRs, edge backends, TSIG keys, failover events, and health rows.
- Focused Dockerized regression passes after implementation:
  - `TestSupportBundleTopologySummaryDropsFreeformTopologyText`
- Adjacent Dockerized Manager API subset passes:
  - `go test ./internal/api -run 'Test(Backup|Restore|SupportBundle|Topology)' -count=1 -v`
- `make test-manager` passes.
- Source gates before evidence sync pass:
  - `make fmt-check`
  - `git diff --check`
  - `python3 scripts/quality/update_active_execution_index.py --validate-only`
  - `make secret-scan`
  - `make contract-check-strict`
- HexShield integration candidate checker passes unchanged with SHA-256 `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`.

## Source Hashes

- `services/manager-api/internal/api/backup.go`: `5c1c7df9cef23347547d1485716253aecdf52371e8694a2cd300a6524aec1850`
- `services/manager-api/internal/api/backup_test.go`: `5fd2f2443df73b4908aabb750215744a483a91358dfbcf03b5904cdf565e93bb`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `297b2ea45c8d18fc7648c52de668c70efc54271e096f634deddc7a44867470e1`

## Non-Claims

This is bounded HDNS-CODEX-M4 Manager support-bundle topology summary redaction hardening only. Real archive streaming, PostgreSQL/WAL PITR restore, destructive isolated restore, recovery reconciliation, production backup custody, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.
