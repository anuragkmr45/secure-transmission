---
title: On-prem required per-zone Agent delivery fences
status: Review
owner: Security Engineer
---

# On-prem required per-zone Agent delivery fences

## Scope

The Manager now has a backward-compatible `HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES`
policy. Lab and developer profiles remain unchanged by default. The on-prem VM1
profile enables the policy, so every `auth-primary` desired state with managed
internal zones receives a complete signed, expiring per-zone delivery-fence
projection before it is persisted.

## Implementation

- `services/manager-api/internal/config/config.go` parses the policy and rejects
  enabling it unless desired-state signing and expiry enforcement are both active.
- `services/manager-api/internal/api/server.go` carries the policy into the API
  server; `cmd/hexdns-manager/main.go` wires the production configuration.
- `services/manager-api/internal/api/node.go` derives the complete fence scope
  from canonical managed-zone projections for direct and topology-generated
  desired state, rejects a partial explicit scope, and allocates the durable
  monotonic fence before signing/persisting the envelope.
- `deploy/onprem/docker-compose.vm1-management.yml` enables the policy. Existing
  VM3 signature, expiry, and public-key verification remain required.
- `services/manager-api/internal/api/node_zone_delivery_fence_test.go` and
  `services/manager-api/internal/config/agent_delivery_test.go` cover automatic
  derivation and fail-closed policy configuration.

## Boundary and limitations

This is a durable signed control-channel anti-replay fence. It is not a
PowerDNS-enforced renewable writer lease, SOA/serving-state ownership,
independent DNS observation, or forward-recovery generation. A later bounded
local smoke starts the real node-local writer Unix-socket server with the real
durable fence store and PowerDNS adapter against a PowerDNS-shaped endpoint; it
proves local complete-RRset replacement, idempotent replay, unresolved
post-apply recovery by read-back, forward recovery to a newer observed
generation without another backend mutation, and stale or old generation/token
rejection before another backend mutation. It also starts two independent local
writer servers with the same durable fence state and verifies changed-payload
replay plus same-generation competition are rejected before a second PowerDNS
PATCH, and verifies an expired writer validity window is rejected before any
PowerDNS mutation. It also verifies a persistent post-apply read-back mismatch
is rejected and remains fenced before another backend mutation on immediate
retry, and replay of a prior committed generation after a newer commit is
rejected before another backend mutation. Duplicate canonical RRset values and
CNAME sibling data are rejected through the runtime gateway boundary before
mutation. Committed-fence advances also read current backend SOA before
mutation, so a restored old fence snapshot cannot authorize an advancing write
whose SOA is not ahead of current PowerDNS read-back. A separate live lab smoke
starts real PowerDNS services and applies a complete SOA/NS/TXT/multi-value A
replacement through the same writer gateway, verifies PowerDNS API read-back
plus direct hidden-primary DNS A/TXT/SOA answers, replays the delivery, and
rejects a stale generation/token without changing live zone state.
Authoritative VIP, secondary convergence, independent observer, independent
multi-host stale-writer observation, PowerDNS-native lease enforcement and
production forward-recovery proof remain open.

## Verification

```text
make test-manager
make fmt-check
python3 scripts/quality/tests/test_onprem_agent_signing.py
python3 scripts/quality/check_compose.py
make lab-zone-writer-smoke
make lab-zone-writer-live-smoke
make test-agent
git diff --check
```

All checks pass for this source. Live on-prem key provisioning, mTLS delivery,
multi-node promotion, independent UAT, and clean-target ARM64 qualification are
not claimed.
