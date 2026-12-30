# Postgres DNS-01 Intent Compile Agent HA Evidence

Date: 2026-07-28

Code commit under test: `cea5a91a0661b751a2b1bc8ed4ab7cad30476a5b`

Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED_BOUNDED_LOCAL_LAB`

## Change Verified

Postgres-backed ACME DNS-01 challenge intents store unassigned `desired_generation` and `cleanup_generation` as `NULL`, matching the migration constraints. The Manager store now selects and transitions those unassigned rows with `IS NULL` predicates instead of treating durable Postgres state as if it used in-memory zero-value integers.

This closes the observed runtime failure where a requested DNS-01 intent stayed `requested`, the generated Agent desired state omitted the TXT RRset, and authoritative DNS returned `NXDOMAIN`.

## Commands

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api -e HEXDNS_POSTGRES_INTEGRATION_URL=postgresql://hexdns:hexdns-lab-only@host.docker.internal:15432/hexdns_manager?sslmode=disable -e HEXDNS_MIGRATIONS_DIR=/workspace/services/manager-api/migrations golang:1.22-alpine go test ./internal/store -run TestPostgresACMEDNS01ChallengeIntentCompileRequestedNullGeneration -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntentCompileDesiredStateMergesTXTValuesAndMarksDesired|TestACMEDNS01ChallengeIntentRequestedListAndCompileRejectFutureProof' -count=1 -v`
- `make lab-hexshield-agent-ha-smoke`
- `make test-manager`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Runtime Result

The fresh `make lab-hexshield-agent-ha-smoke` run passed.

Observed bounded lab zone: `acme-agent-1785192466.corp.internal.`

ACME DNS-01 evidence:

- Present intent recorded by Manager, then published through the fenced Agent zone-writer path.
- Direct authoritative TXT served from the hidden primary at SOA serial `2026072501`.
- Secondary 1, secondary 2, site A gateway, and site B gateway returned the expected complete TXT RRset before cleanup.
- Manager authoritative observation history matched the present observed state.
- Cleanup intent recorded by Manager, then published through the fenced Agent zone-writer path.
- Cleanup was observed at SOA serial `2026072502`.
- Hidden primary, both secondaries, and both site gateways returned TXT absence after cleanup.
- Cleanup observed-state history matched.

HexShield application-record evidence:

- FQDN: `hexshield-app.acme-agent-1785192466.corp.internal.`
- Agent zone-writer status: `succeeded`
- Observed SOA serial: `2026072503`
- A RRset: `10.20.60.81`, `10.20.60.82`
- Hidden primary, secondary 1, secondary 2, site A gateway, and site B gateway all returned the complete A RRset.
- Authoritative verification: `observed`
- Retained binding readback: `true`

## Cleanup

The generated `.hexdns-lab` tree was removed after recording this sanitized summary because it contained generated lab transfer secret material. Exact project-scoped lab containers, volumes, and networks were removed. A post-cleanup audit found no project-scoped HexDNS/lab containers, volumes, networks, `.hexdns-lab`, Python cache, coverage, or pytest artifacts.

## Remaining Limits

This is local Docker lab evidence only. It does not prove production PostgreSQL/PowerDNS operation, production VIP convergence, production independent observer evidence, SecureCommKit certificate lifecycle automation, broad UAT, or GA release readiness.
