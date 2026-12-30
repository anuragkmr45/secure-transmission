---
title: ACME DNS-01 production authoritative observation policy evidence
status: Review
owner: Security Engineer
---

# ACME DNS-01 Production Authoritative Observation Policy

## Scope

This evidence covers bounded production-profile configuration corrections
through source commit `ad8205f32b3c37e37a9e43518ac1fa4832d988cb`. Manager
already supported fail-closed ACME DNS-01 authoritative TXT probes through
`HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE`, and the on-prem VM1 Manager compose
profile now passes those settings into the production deployment. The Manager
production desired-state runtime profile also rejects startup when ACME DNS-01
authoritative observation is disabled, preventing production from silently
accepting provider export read-back as DNS liveness proof.

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED` for production startup and
on-prem configuration alignment. This is static config, Compose, environment,
documentation, and test evidence only; it is not production runtime, UAT, or
certificate issuance proof.

## Verified Behavior

- `deploy/onprem/docker-compose.vm1-management.yml` passes
  `HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE` to Manager with default `true`.
- The on-prem Manager profile wires
  `HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER`,
  `HEXDNS_ACME_DNS01_AUTHORITATIVE_PORT`,
  `HEXDNS_ACME_DNS01_AUTHORITATIVE_PROTOCOL`, and
  `HEXDNS_ACME_DNS01_AUTHORITATIVE_TIMEOUT_MS`.
- A blank on-prem `.env` authoritative server falls back through the compose
  default to `HEXDNS_DNS_IP`, which is VM3 DNS in the documented layout.
- `deploy/onprem/.env.example` documents the fail-closed production policy and
  warns operators not to use a recursive resolver or the PowerDNS API endpoint
  as the observation source.
- `deploy/onprem/README.md` documents the on-prem authoritative-observation
  boundary and the approved override path for an authoritative server or
  gateway/VIP.
- `docs/integrations/SECURECOMMKIT_ACME_DNS01.md` distinguishes the on-prem
  production default from lab defaults and preserves the rule that provider
  export alone is not authoritative serving-state proof when the policy is on.
- `scripts/quality/tests/test_onprem_agent_signing.py` enforces the on-prem
  compose, environment example, and README contract.
- `services/manager-api/internal/config/config.go` rejects
  `HEXDNS_DESIRED_STATE_ENVIRONMENT=production` unless
  `HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE=true`.
- `services/manager-api/internal/config/agent_delivery_test.go` covers the
  valid production runtime profile plus fail-closed cases where authoritative
  observation is disabled or the authoritative server is missing.

## Reviewed Hashes

- `services/manager-api/internal/config/config.go`:
  `f56a1522b3da1c99304660750ed04e60f500939a5e89d0e8ce7af44253a0b5be`
- `services/manager-api/internal/config/agent_delivery_test.go`:
  `7152f67a90cc4b3a13c6fdd9aa26db1398deb030497ee375deee3854077096c1`

## Verification

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns/services/manager-api:/workspace -w /workspace golang:1.22-alpine go test ./internal/config -run 'TestProductionDesiredStateEnvironmentRequiresSignedExpiringFencedCustody|TestACMEDNS01AuthoritativeObservationCanBeRequired|TestACMEDNS01AuthoritativeObservationRejectsUnsafeTransport|TestRequiredAgentZoneDeliveryFencesNeedSignedExpiringState|TestAgentZoneRecordSetsNeedRequiredZoneFences' -count=1 -v
make test-manager
make fmt-check
make contract-check-strict
make docs-check
make tracker-check
make secret-scan
python3 scripts/quality/update_active_execution_index.py
git diff --check
```

These commands passed on 2026-07-26. Previous on-prem wiring verification for
the same policy remains:

```text
python3 scripts/quality/tests/test_onprem_agent_signing.py
python3 scripts/quality/check_compose.py
make contract-check-strict
make fmt-check
make secret-scan
make docs-check
make tracker-check
git diff --check
```

The listed commands passed on 2026-07-25. A focused Dockerized Manager config
test also passed:

```text
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/config -run 'ACMEDNS01Authoritative|Agent' -count=1
```

## Limitations

This does not start the on-prem four-VM topology, prove production PostgreSQL or
PowerDNS operation, prove production dnsdist/VIP convergence, prove
SecureCommKit or cert-manager workload certificate lifecycle automation, close
UAT, or close GA/release gates. It only closes the production-profile
contradiction where the fail-closed authoritative DNS-01 policy existed in
Manager but could be disabled in a production desired-state runtime or omitted
from the on-prem Manager compose profile.
