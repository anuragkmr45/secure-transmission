# ACME authoritative observation policy — 7caf693

## Scope

Commit `7caf693` makes independent authoritative DNS observation an explicit,
fail-closed policy for ACME DNS-01 propagation checks. The provider export
remains required in every mode. When the policy is enabled, the Manager must
also be configured with `HEXDNS_ACME_DNS01_AUTHORITATIVE_SERVER` and the check
does not report propagation until the independent TXT query passes.

This is a bounded Manager-side observation gate. It does not issue, renew,
install, revoke, or rotate application/workload certificates. Those remain the
approved site-PKI or SecureCommKit/HexShield trust-plane responsibility; HexDNS
only publishes temporary `_acme-challenge` TXT proof and records metadata.

## Implementation evidence

Evidence:

- `services/manager-api/internal/config/config.go`: parses
  `HEXDNS_ACME_DNS01_REQUIRE_AUTHORITATIVE`, validates explicit boolean input,
  and rejects enabled policy without an authoritative server.
- `services/manager-api/internal/api/acme_dns01.go`: capabilities expose
  `authoritativeDNSQueryRequired`; `waitForACMEDNS01Propagation` returns a
  non-propagated result before provider access when required observation is not
  configured and otherwise requires the independent probe after provider
  export observation.
- `services/manager-api/internal/api/server.go` and
  `services/manager-api/cmd/hexdns-manager/main.go`: wire the policy from
  process configuration into the API server.
- `services/manager-api/internal/config/agent_delivery_test.go`: covers
  missing-server rejection, successful retention, and invalid boolean input.
- `services/manager-api/internal/api/acme_dns01_test.go`: covers the
  fail-closed propagation result when required observation is absent.
- `services/manager-api/openapi/openapi.yaml`: documents the required
  independent observation behavior for capabilities and check endpoints.
- `deploy/onprem/.env.example` and
  `docs/integrations/SECURECOMMKIT_ACME_DNS01.md`: expose the production policy
  and retain the lab-disabled default.

## Verification

Evidence:

- Dockerized focused tests:
  `go test ./internal/config ./internal/api -run 'Test(ACMEDNS01|ACME|RequiredAgentZoneDeliveryFences)' -count=1`
  passed.
- Dockerized `make test-manager` passed all Manager packages.
- `make fmt-check` passed.
- `make lint` passed.
- `make contract-check-strict` passed, including OpenAPI route parity
  (`191/191`), version consistency (`13/13`), and Compose rendering (`11/11`).
- `make tracker-check` passed (`545` rows; `100` Done, `172` Review,
  `251` Backlog, `13` In Progress, `8` Deferred, `1` Blocked, `0` Ready).
- Traceability validation passed (`386/386`) after the reviewed-file hashes
  were updated for this commit.
- `make test-security` was attempted. Its log-redaction phase passed, then the
  isolated security-hardening network failed before execution because the
  Docker daemon already has an overlapping `lab_lab` subnet. This environment
  precondition is recorded as a blocker; no security result is overclaimed.

The combined `make docs-check` invocation initially reported the expected
reviewed-file hash drift before the state manifest was synchronized; the
subsequent traceability check passed after synchronization. No security or
production acceptance claim is made by this evidence.
