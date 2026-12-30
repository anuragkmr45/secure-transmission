# Agent zone record-set policy-first gate

## Result

At current worktree source after `64f4440`, Agent desired-state verification
rejects DNS zone record-set payloads by local writer policy before deep parsing
the attacker-controlled writer payload.

When `zoneRecordSets` are present, a renderer-only Agent now fails with the
writer-gateway policy error before validating writer delivery identity, zone
fences, hashes or RRsets. An Agent with the gateway enabled but without the
required zone-fence policy similarly fails with the zone-delivery-fence policy
error before parsing malformed writer payload fields.

## Evidence

Evidence:

- `services/agent/cmd/hexdns-agent/main.go` checks `ZoneWriterEnabled` and
  `RequireZoneDeliveryFences` before calling `desiredStateWriterRequests`.
- `services/agent/cmd/hexdns-agent/main_test.go` adds
  `TestVerifyDesiredStateRejectsZoneRecordSetsByPolicyBeforePayloadParsing`,
  proving disabled writer profiles do not parse malformed writer nonce or fence
  identity before failing closed on policy.

## Verification

Evidence:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'TestVerifyDesiredStateRejectsZoneRecordSets(ByPolicyBeforePayloadParsing|UntilWriterGatewayWired|RequireFencePolicy)' -count=1`
  passed.

## Scope and remaining work

This is bounded Agent desired-state source hardening for the M1 control-plane
boundary. It is not live PowerDNS publication proof, production VIP evidence,
independent observer evidence, rollback-resistant Agent state, clean-target
`HDNS-T0398`, human UAT, release, or GA readiness.
