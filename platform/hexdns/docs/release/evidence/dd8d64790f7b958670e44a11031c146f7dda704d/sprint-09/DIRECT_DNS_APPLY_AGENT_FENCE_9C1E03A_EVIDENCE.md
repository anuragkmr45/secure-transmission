---
title: On-prem direct DNS apply Agent-fence boundary
status: verified-bounded
source_sha: 9c1e03aceb3d6adc3e94424bb655a342d3bafa51
scope: Bootstrap-only Manager compatibility provider mutation
owner_role: DNS Engineer and Security Engineer
last_reviewed_sha: 9c1e03aceb3d6adc3e94424bb655a342d3bafa51
last_reviewed_date: 2026-07-20
related_requirements: NFR-SEC-001;TRD-MAT-002;GA-MAT-005
related_adrs: ADR-0007;ADR-0023;ADR-0024
---

# Direct DNS apply boundary at `9c1e03a`

## Result

The on-prem profile already requires signed, expiring Agent zone-delivery
fences. This change makes that requirement effective at the direct Manager
provider route: with `HEXDNS_REQUIRE_AGENT_ZONE_DELIVERY_FENCES=true`, only an
unmanaged `create_zone` bootstrap action is permitted. Steady-state zone and
RRset operations are rejected before provider planning or dispatch with
`DIRECT_DNS_APPLY_AGENT_REQUIRED` and are audited as denied. Profiles with the
fence policy disabled retain existing lab/developer compatibility behavior.

This is a bounded compatibility-lane cutover. It does not implement the
target Agent PowerDNS writer, renewable PowerDNS lease, cross-node promotion,
independent observer, or newer-generation recovery.

Evidence labels:

- `VERIFIED_CODE`: `directDNSApplyPolicy` gates the `/api/v1/dns/apply` handler.
- `VERIFIED_TEST`: Manager tests cover allowed unmanaged bootstrap create and
  denied steady-state update, including the denied audit event.
- `VERIFIED_CONFIG`: on-prem Compose enables the fence policy; `.env.example`
  documents direct apply as bootstrap-only.
- `PARTIAL`: the real Agent-to-PowerDNS writer and serving-side lease remain
  unimplemented.

## Implementation evidence

Evidence:

- `services/manager-api/internal/api/server.go:2333-2349` — direct apply
  checks the Agent-fence policy before dry-run/provider dispatch.
- `services/manager-api/internal/api/server.go:2403-2420` — unmanaged
  `create_zone` is the only compatibility operation allowed when fences are
  required.
- `services/manager-api/internal/api/server.go:3636-3639` — typed
  `DIRECT_DNS_APPLY_AGENT_REQUIRED` response.
- `services/manager-api/internal/store/store.go:31` — sentinel error used by
  the route and error mapper.
- `services/manager-api/internal/api/server_test.go:312-348` — positive and
  negative route coverage.
- `deploy/onprem/docker-compose.vm1-management.yml:45-67` — on-prem direct
  apply compatibility flag and required delivery-fence policy.
- `deploy/onprem/.env.example:174-185` — operator instruction to disable
  direct apply and restart before steady state.

## Commands and results

All commands were run against committed source `9c1e03a`.

1. `make test-manager` — PASS for every Manager package.
2. `make fmt-check` and `git diff --check` — PASS.
3. `make test-security` — PASS for log redaction, security hardening, audit
   integrity, compliance, identity, and secret scan; `make lab-down` removed
   run-owned lab containers and network.
4. `make contract-check-strict` — PASS: OpenAPI `191/191`, version `13/13`,
   Compose `11/11`; existing non-strict runtime hardening baseline reported
   364 findings without contract errors.
5. `make lab-up && make test-regression; make lab-down` — Manager/Agent suites,
   direct PowerDNS/Unbound/dnsdist DNS checks, workflow publication, secure
   Agent, service-health, and HA DNS all passed. The aggregate then stopped at
   the existing frontend Docker fixture precondition:
   `frontend-docker: ERROR: current frontend Manager fixture image lacks a
   local approval record`. Therefore this run is not claimed as a complete
   regression pass; no frontend assertion was skipped or weakened. The lab
   stack was torn down with the supported `make lab-down` sequence.

## Scope limits

The boundary prevents the configured on-prem Manager compatibility path from
being a second steady-state writer. It does not prove Agent-only record
publication, PowerDNS-enforced renewable fencing, epoch/promotion protocol,
independent DNS observation, rollback-resistant state, multi-Manager/database
failover, production PKI or certificate lifecycle, broad UAT, clean-target
`HDNS-T0398`, release provenance, or GA acceptance.
