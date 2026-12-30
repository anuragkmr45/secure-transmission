# ACME DNS-01 Authoritative Whitespace Configuration Evidence

## Scope

Bounded HDNS-CODEX-M4/HDNS-CODEX-M2 Manager ACME DNS-01 authoritative-observation truth-model hardening.

Source commit `49b7f53d3d32ed07c7db26939baaa245403fe276` makes whitespace-only authoritative DNS-01 observer configuration behave as unconfigured instead of configured-but-invalid. Non-blank malformed authoritative server values remain configured-but-invalid.

## Changed Runtime Truth

- Whitespace-only `ACMEDNS01AuthoritativeServer` is treated as absent after trimming.
- Capabilities now report `authoritativeDNSQueryConfigured=false` and `authoritativeDNSQueryValid=true` for whitespace-only observer configuration.
- Required authoritative observation with whitespace-only observer configuration fails closed as `authoritative-query-required-unconfigured`.
- Malformed non-blank authoritative server values still report configured-but-invalid evidence.
- Provider and Agent publication evidence paths no longer overclaim independent authoritative observation when the only configured value is whitespace.

## Verification

- Expected-red focused Dockerized Manager regressions failed before implementation because whitespace-only observer configuration reported `authoritativeDNSQueryConfigured=true`, `authoritativeDNSQueryValid=false`, and `mode=authoritative-query-invalid-configuration`.
- Focused Dockerized `go test ./internal/api -run 'TestACMEDNS01CapabilitiesTreatWhitespaceAuthoritativeProbeAsUnconfigured|TestWaitForACMEDNS01PropagationTreatsWhitespaceAuthoritativeServerAsUnconfigured' -count=1 -v` passed after implementation.
- Adjacent Dockerized ACME DNS-01 capabilities and propagation subset passed after implementation.
- `make test-manager` passed.
- Source gates before evidence sync passed: `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, and `make secret-scan`.
- `make contract-check-strict` and the standalone HexShield candidate checker failed before manifest repin only because `hexdns_commit_sha` was stale for `services/manager-api/internal/api/acme_dns01.go`.
- `python3 scripts/quality/check_hexshield_contract_candidate.py` passed after `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was repinned to `49b7f53d3d32ed07c7db26939baaa245403fe276`.
- Post-sync gates passed: `make docs-check`, `make fmt-check`, `git diff --check`, `python3 scripts/quality/update_active_execution_index.py --validate-only`, `make secret-scan`, `make contract-check-strict`, `make tracker-check`, and `python3 scripts/quality/check_hexshield_contract_candidate.py`.

## Artifact Hashes

- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` SHA-256 `0f754bc52dfa227be9cf04533173a67a24429cc153dfbb2e38b6367a54211fa2`
- `services/manager-api/internal/api/acme_dns01.go` SHA-256 `feb6cc1078fbc4c2a6d23820ca88723602c66a8b3bbc7fd14fc568710cbdd6c0`
- `services/manager-api/internal/api/acme_dns01_test.go` SHA-256 `fac15a6338f8f8d3409fc052a31f6a62e6160ebfff0840e0759392b4093826f6`

## Remaining Boundaries

This is bounded Manager API source-test and candidate-pin evidence only. It does not prove production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target `HDNS-T0398`, external acceptance, human UAT, release, or GA readiness.
