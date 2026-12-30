# PowerDNS catalog API ledger gate

## Result

At current worktree source after `19c0fa3`, Manager direct DNS apply and
governed workflow execution preserve the PowerDNS catalog default-deny boundary
as a durable failed provider mutation, not an ambiguous provider outcome and not
an unresolved retryable attempt.

When a non-dry-run RRset mutation returns `dns.ErrCatalogZoneMutation`, the
Manager API returns HTTP `409` with `DNS_CATALOG_ZONE_DISABLED`, emits one
`zone.provider_mutation.failed` audit event with the same error code, and
finishes the provider-mutation ledger row as `failed` without observed
serving-state hash or serial evidence. Workflow execution also lands in a
failed change-request execution state with a failed item result. The response
does not expose catalog identity details.

## Evidence

Evidence:

- `services/manager-api/internal/api/server.go` handles
  `dns.ErrCatalogZoneMutation` in the shared provider mutation execution paths
  and maps the public API boundary to `DNS_CATALOG_ZONE_DISABLED`.
- `services/manager-api/internal/api/rrset_preservation_test.go` adds
  `TestDirectDNSApplyCatalogZoneRejectionFinishesProviderMutationFailed`,
  proving a planned direct apply can proceed to the non-dry-run catalog guard
  while the actual apply is recorded as a safe failed provider attempt.
- `services/manager-api/internal/api/rrset_preservation_test.go` adds
  `TestWorkflowDNSApplyCatalogZoneRejectionFinishesProviderMutationFailed`,
  proving an approved workflow execution retains the same failed provider
  mutation evidence and failed execution state when the provider returns the
  catalog guard error.
- Existing PowerDNS provider regressions continue to prove catalog zone create,
  catalog member mutation, and Producer/Consumer mutation are rejected before
  remote writes.

## Verification

Evidence:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestDirectDNSApplyCatalogZoneRejectionFinishesProviderMutationFailed -count=1`
  passed.
- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(Direct|Workflow)DNSApplyCatalogZoneRejectionFinishesProviderMutationFailed' -count=1`
  passed.
- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestDirectDNSApply(CatalogZoneRejectionFinishesProviderMutationFailed|ReasonCannotSelectACMEDNS01ProviderLane|RecordPlanDoesNotReadBackOrMutateProvider)|TestWorkflowProviderMutationIdempotencyKeyIsStableScopedAndBounded' -count=1`
  passed.
- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/dns -run 'TestPowerDNSProviderRejectsCatalog(ZoneCreateBeforeWrite|MemberMutation|ProducerConsumerMutation)' -count=1`
  passed.

## Scope and remaining work

This is a bounded V1 catalog mutation safety gate. It is not catalog lifecycle
support, producer or consumer management, catalog membership synchronization,
mass-deletion enablement, a mixed-version rollout proof, a restart/retry smoke,
an Agent-only writer lease, independent production observer evidence,
production PowerDNS/PostgreSQL/VIP proof, clean-target `HDNS-T0398`, human UAT,
release, or GA readiness.

Catalog zones and catalog members remain disabled and ineligible for V1 canary
or cutover until a separate accepted safeguard design and destructive-path
evidence exists.
