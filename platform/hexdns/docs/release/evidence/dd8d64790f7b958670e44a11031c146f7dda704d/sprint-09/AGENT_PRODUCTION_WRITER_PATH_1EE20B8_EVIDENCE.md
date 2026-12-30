---
title: Agent production apply requires fenced local writer
status: current-source evidence
source_sha: 1ee20b8b0c17c7eacaea6d5bc04070ef1bacc503
scope: Agent production apply, on-prem VM3 writer custody, and static Compose contract
---

# Agent production apply requires fenced local writer

## Result

At source `1ee20b8b0c17c7eacaea6d5bc04070ef1bacc503`, the Agent no longer
accepts a production `allowApply=true` configuration unless the node-local
fenced PowerDNS writer is enabled with an exact Unix socket path. The on-prem
VM3 template now makes that writer the normal Agent production publication path:
`--profile agent` starts the Agent and the writer, Agent diagnostics stay
loopback-only, and the PowerDNS API key remains mounted only into the writer
container.

## Evidence

Evidence:

- `services/agent/internal/config/config.go` — `validateApplyObservation`
  rejects production real apply without `zoneWriterEnabled=true`.
- `services/agent/internal/config/config_test.go` —
  `TestLoadProductionRuntimeProfileRequiresApplyObservationGate` covers the
  new fail-closed production apply case and the valid writer-enabled case.
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml` — VM3 Agent defaults
  to `HEXDNS_AGENT_ALLOW_APPLY=true`,
  `HEXDNS_AGENT_ZONE_WRITER_ENABLED=true`, and
  `/run/hexdns-zone-writer/writer.sock`; the `zone-writer` service is attached
  to the `agent` profile and owns the PowerDNS API credential mount.
- `deploy/onprem/.env.example` and `deploy/onprem/README.md` — operator-facing
  defaults now describe the writer as the normal production publication path,
  while observation-only mode must disable all writer/apply controls together.
- `scripts/quality/tests/test_validators.py` —
  `OnPremDataPlaneHardeningTests` asserts the production writer profile,
  loopback Agent diagnostics, file-backed PowerDNS API custody, and runbook text.

## Verification

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/config -run 'TestLoadProductionRuntimeProfileRequiresApplyObservationGate|TestLoadRejectsPartiallyConfiguredZoneWriter|TestLoadRejectsZoneWriterWithoutSignedExpiringFences|TestLoadAcceptsExplicitDisabledZoneWriterAndEnvironmentOptIn' -count=1 -v
python3 scripts/quality/tests/test_onprem_agent_signing.py
python3 -m unittest scripts.quality.tests.test_validators.OnPremDataPlaneHardeningTests
python3 scripts/quality/check_compose.py
make test-agent
make fmt-check
git diff --check
```

All listed checks passed.

## Scope limits

This closes an internal configuration and contract gap only. It does not claim
live production mTLS reconnect, production CA rollover, independent DNS
observation, multi-node promotion/failover, clean-target `HDNS-T0398`, broad
UAT, release, or GA acceptance.
