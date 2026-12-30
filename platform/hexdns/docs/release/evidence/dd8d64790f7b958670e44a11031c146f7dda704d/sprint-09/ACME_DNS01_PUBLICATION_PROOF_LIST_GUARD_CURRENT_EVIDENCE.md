# ACME DNS-01 Publication Proof List Guard Current Evidence

- Date: 2026-07-28
- Source commit: `a71179b79d8787023b793a6acc7b10c5700c3d77`
- Related tasks: `HDNS-B0018`, `HDNS-S005`
- Scope: bounded Manager store ACME DNS-01 Agent-publication list hardening.

## Change

ACME DNS-01 protected-value listing now requires retained publication identity
proof before SeedStore or PostgresStore returns a row for Agent-fenced desired
state compilation. Requested and cleanup-requested publication lists require the
normal clean lifecycle proof plus exact zone-scoped challenge FQDN, SHA-256 value
fingerprint, encrypted protected value/key binding, ACME owner, requester and
optional identity metadata, valid TTL, idempotency key, and canonical lifecycle
timestamps.

Malformed retained rows are ignored at the publication boundary instead of being
exposed to Manager node desired-state generation.

## Expected-Red Proof

Before the implementation, the focused Dockerized store regression failed
because corrupt requested retained rows were still listed for desired-state
compilation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(Requested|CleanupRequested)ListRejectsCorruptPublicationProof' -count=1 -v
```

Result: expected failure. `ListRequestedACMEDNS01ChallengeIntentProtectedValues`
returned rows with out-of-zone challenge FQDNs, malformed fingerprints, wrong
owners, malformed identity metadata, invalid TTLs, protected-value key drift, and
plaintext protected values.

## Verification

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(Requested|CleanupRequested)ListRejectsCorruptPublicationProof' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'ACMEDNS01|DNS01' -count=1
make test-manager
make fmt-check
python3 scripts/quality/validate_tracker.py
make docs-check
make secret-scan
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

Result: pass.

The HexShield integration candidate was checked after source commit
`a71179b79d8787023b793a6acc7b10c5700c3d77` and failed with the expected stale
`hexdns_commit_sha` diagnostic for:

- `services/manager-api/internal/store/acme_dns01_intent.go`
- `services/manager-api/internal/store/acme_dns01_intent_postgres.go`

The candidate was then repinned to
`a71179b79d8787023b793a6acc7b10c5700c3d77` with `generated_at` unchanged at
`2026-07-27T09:16:14Z`. The repinned candidate SHA-256 is
`ff6bd504f76f7d347a0cef444c406f029f3ee52591239a319a45d65757c4fbb5`.

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store source-test and candidate-pin
evidence only. Production DNS/VIP behavior, production independent observer
evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external
acceptance, UAT, release, and GA remain open.
