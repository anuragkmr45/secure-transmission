# Manager Production Desired-State Custody Evidence

Date: 2026-07-26
Source commit: 63592c5e18123b336e45b47e7b2cca4555af8ea6
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Manager configuration now fails closed when the desired-state envelope
environment is `production` but the production signing custody boundary is not
explicit. This prevents production-labeled desired-state envelopes from being
issued unsigned, without expiry enforcement, without zone-delivery fences, or
from development auto-created signing keys.

## Evidence

- `services/manager-api/internal/config/config.go` requires
  `HEXDNS_DESIRED_STATE_SIGNING_ENABLED=true`,
  `HEXDNS_DESIRED_STATE_EXPIRY_ENFORCED=true`, and
  `HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true` whenever
  `HEXDNS_DESIRED_STATE_ENVIRONMENT=production`.
- The same guard rejects
  `HEXDNS_DESIRED_STATE_SIGNING_DEV_AUTO_CREATE=true` in production desired-state
  environment mode.
- `services/manager-api/internal/config/agent_delivery_test.go` covers the
  accepted production desired-state configuration and rejects signing-disabled,
  expiry-disabled, fence-disabled, and dev-auto-create production variants.

## Reviewed Hashes

- `services/manager-api/internal/config/config.go`: `d938e2943eaec8d11a4ae27a477d2c718cc3649d3c356ea38fa04c6d467ce870`
- `services/manager-api/internal/config/agent_delivery_test.go`: `68b1977818067bebe368a15e4ab2953f8313f9e8736fa774d17229d52a425377`

## Verification

- Dockerized focused `go test ./internal/config -run 'TestProductionDesiredStateEnvironmentRequiresSignedExpiringFencedCustody|TestRequiredAgentZoneDeliveryFencesNeedSignedExpiringState|TestDesiredStateEnvironmentMustBeExactSupportedValue' -count=1 -v` passed.
- `make test-manager` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `make tracker-check` passed with tracker validation, traceability validation, and 189/189 validator tests.
- `git diff --check` passed.

## Limits

This is bounded Manager configuration and source-test evidence. It does not
prove live production mTLS reconnect, external signing-key custody or rotation
ceremony, revocation distribution, CA rollover, workload-certificate lifecycle,
multi-replica continuity, independent QA/UAT, clean-target `HDNS-T0398`,
release, production acceptance, or GA. `HDNS-B0013` remains In Progress.
