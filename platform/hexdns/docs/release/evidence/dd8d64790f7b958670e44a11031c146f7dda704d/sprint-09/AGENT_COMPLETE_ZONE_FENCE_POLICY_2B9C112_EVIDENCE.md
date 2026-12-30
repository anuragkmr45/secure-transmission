# Agent complete zone-fence policy evidence

## Scope

Commit `2b9c112` closes the production-side gap where an auth-primary Agent
could accept a signed desired-state envelope containing no per-zone delivery
fences. The new `RequireZoneDeliveryFences` policy is opt-in for lab and
developer compatibility and is required by the Agent `production` runtime
profile. When enabled, an auth-primary desired state must contain a valid
fence for every `internalZones` entry; a missing or partial fence set fails
closed before retention or apply. The existing signature, expiry, role, scope,
epoch and monotonic high-water checks remain in force.

The on-prem VM3 Compose profile and `.env.example` enable
`HEXDNS_AGENT_REQUIRE_ZONE_DELIVERY_FENCES=true`, matching the Manager's
`HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true` policy. This prevents a
config-only desired-state delivery from being treated as sufficient in the
production profile while leaving lab fixtures unchanged.

## Evidence

- `services/agent/internal/config/config.go`
  - `Config.RequireZoneDeliveryFences` and strict environment parsing.
  - Production-profile validation requires signed, expiring state and complete
    zone-fence policy.
- `services/agent/cmd/hexdns-agent/main.go`
  - `verifyDesiredState` checks complete fence coverage for local and desired
    `auth-primary` roles.
- `services/agent/cmd/hexdns-agent/main_test.go`
  - `TestVerifyDesiredStateZoneDeliveryFencesRequireSignedExpiringPrimaryScope`
    covers valid complete coverage, config-only rejection, and partial-zone
    rejection.
- `services/agent/internal/config/config_test.go`
  - Covers lab default, environment loading, and secure production-profile
    requirements.
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml`
- `deploy/onprem/.env.example`
  - Production configuration enables the policy explicitly.

## Verification at `2b9c112`

- Focused Agent config and desired-state tests: PASS.
- `make test-agent`: PASS for all Agent packages.
- `make fmt-check`: PASS.
- `python3 scripts/quality/check_compose.py`: PASS, all 11 Compose profiles,
  zero errors (364 non-strict hardening findings remain the documented
  baseline).
- `make lint`: PASS for Manager and Agent vet checks.

## Boundary and remaining work

This is a local acceptance guard and signed delivery anti-replay boundary. It
does not create a PowerDNS-enforced renewable writer lease, promotion/epoch
authority, an independent DNS observer, or multi-Manager/database-failover
proof. The Agent still needs production activation/read-back, serving
continuity, independent outage/restart QA, rollback-resistant state, and UAT
under `HDNS-B0011`/`HDNS-B0012`/`HDNS-B0013`. Workload/application certificate
issuance and lifecycle remain SecureCommKit/HexShield/site-PKI scope.
