# ACME and DNSSEC Agent-provider fence evidence

## Scope

Commit `f787f54` closes the remaining Manager-side provider mutation lanes when
`HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true`. This is a fail-closed
eligibility boundary; it does not implement the missing fenced Agent-to-
PowerDNS publication path.

## Verified from code

- `services/manager-api/internal/api/dnssec.go`: DNSSEC enable and disable
  return `409 DNSSEC_AGENT_REQUIRED`, append a denied audit event, and return
  before `executeDNSSECProviderMutation` can create a provider attempt or call
  PowerDNS. DNSSEC plan, status, trust-anchor reads and validation remain
  read-only.
- `services/manager-api/internal/api/acme_dns01.go`: ACME DNS-01 present,
  cleanup and cleanup-stale return `409 ACME_DNS01_AGENT_REQUIRED`, append a
  redacted denied audit event, and return before Manager record or provider
  mutation. Propagation checking remains read-only. Capabilities report
  `status=agent_delivery_required` and `mutationPath=fenced-agent-required`.
- `services/manager-api/internal/api/dnssec_test.go`: fenced DNSSEC enable and
  disable prove zero provider calls, zero unresolved provider attempts and
  denied audit codes.
- `services/manager-api/internal/api/acme_dns01_test.go`: fenced ACME present,
  cleanup and cleanup-stale prove zero provider calls, no automation-owned
  Manager record mutation and redacted denied audit codes.
- `services/manager-api/openapi/openapi.yaml`: documents the two denial codes
  and the capability response boundary.

## Verified from configuration and documentation

- `deploy/onprem/.env.example` and
  `deploy/onprem/docker-compose.vm1-management.yml` enable
  `HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true`; routine Manager provider
  publication is therefore denied until the fenced Agent lane exists.
- `docs/architecture/DNS_STATE_AND_LIFECYCLE.md` records that DNSSEC and ACME
  provider mutations are also fenced, while read-only validation/checks remain
  available.
- `docs/release/KNOWN_LIMITATIONS.md` retains the production gaps: Agent-only
  PowerDNS writer ownership, renewable lease/fencing, independent observation,
  forward recovery, failover/PITR, and production SecureCommKit/HexShield
  certificate lifecycle evidence remain open.

## QA evidence

Commands run against the committed source:

```text
docker ... go test ./internal/api -run 'Test(DNSSECProviderMutationFailsClosedWhenAgentDeliveryFenceIsRequired|ACMEDNS01ProviderMutationsFailClosedWhenAgentDeliveryFenceIsRequired)' -count=1
ok   hexdns.local/manager-api/internal/api

docker ... go test ./internal/api -count=1 -timeout=90s
ok   hexdns.local/manager-api/internal/api

make fmt-check
make contract-check-strict
```

The strict contract run reported OpenAPI route parity `191/191`, version
consistency `13/13`, and Compose rendering `11/11` with zero errors. The
non-strict Compose hardening baseline still reports its known findings.

## Not proven

This evidence does not prove Agent publication, PowerDNS-enforced renewable
writer fencing, DNSSEC key custody/rollover, ACME asynchronous outbox delivery,
independent DNS observation, forward recovery, multi-Manager/database
failover, production PKI or SecureCommKit/HexShield issuance/rotation, broad
UAT, clean-target ARM64 qualification (`HDNS-T0398`), release or GA.
