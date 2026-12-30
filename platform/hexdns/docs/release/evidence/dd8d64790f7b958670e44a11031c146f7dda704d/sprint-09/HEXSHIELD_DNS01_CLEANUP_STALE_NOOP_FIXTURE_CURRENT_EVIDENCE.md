---
title: HexShield DNS-01 cleanup-stale no-op fixture evidence
status: current-worktree evidence
updated: 2026-07-27
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# HexShield DNS-01 Cleanup-Stale No-Op Fixture

Source commit `ecf49b76ce434a76a69b2ce7c4c5df35fbceb28a` extends the
HexShield integration-candidate contract package with an explicit
`RequestDNS01CleanupStale` result fixture for the terminal no-op state where no
stale automation-owned cleanup intents are present.

## Change

- Added `dns01-cleanup-stale-response-no-stale-intents.json` with
  `providerStatus=no_stale_intents`, `cleaned=0`, `preserved=0`, and
  `retryable=false`.
- Updated `check_hexshield_contract_candidate.py` so both cleanup-stale result
  fixtures are schema-covered and semantically required.
- Extended the cleanup-stale validator regression so the no-op fixture rejects
  retryable polling and rejects stale intent IDs when no stale intents exist.
- Updated `README.md` to document the cleanup-stale no-op result as terminal
  and not proof of provider cleanup or authoritative absence.
- Repinned `HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` to source commit
  `ecf49b76ce434a76a69b2ce7c4c5df35fbceb28a`.

## Reviewed Hashes

- `contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-response-no-stale-intents.json`
  SHA-256:
  `762c7ab3f872e83ec14b2a231ebf4d7e5a4f2917c460f93e91ffe46893e3ec0d`
- Fixture bundle SHA-256:
  `6a825a5c7e4bc89ef230579856fbb9f854aa1d8137398a9ddc32d1de4ee5ce0a`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
  SHA-256:
  `070993e3e1d8e8ba6124f6e8c8f7054b561535711b9b957fc086463dd1254eab`

## Verification

Executed in this worktree:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_dns01_cleanup_stale_fixture_preserves_agent_intent_truth_model -v
python3 -m json.tool contracts/hexdns-hexshield/v1/fixtures/dns01-cleanup-stale-response-no-stale-intents.json
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py
make contract-check-strict
make tracker-check
make fmt-check
make secret-scan
git diff --check
```

All commands above passed after the candidate manifest was repinned to the
source commit. `make docs-check` was run before updating this evidence/state and
failed only because the reviewed material hashes for
`check_hexshield_contract_candidate.py` and `test_validators.py` had not yet
been refreshed.

## Cleanup

No repository cache/build directories were present for removal. No
`com.docker.compose.project=hexdns` containers or volumes were present, and no
project-named HexDNS/HexShield images were found before the source commit.

## Remaining Gates

This is bounded HexShield contract package evidence. It is not production
PowerDNS/PostgreSQL/dnsdist/VIP proof, independent production authoritative
observation, SecureCommKit/HexShield certificate lifecycle automation, broad
Dockerized browser UAT, release, production, or GA readiness. HDNS-B0018 remains
In Progress.
