---
title: Agent preflight auth mode exactness evidence
status: Review
owner: Security Engineer
---

# Agent Preflight Auth Mode Exactness Evidence

## Scope

This bounded HDNS-B0013/HDNS-S005 slice makes Agent preflight security
decisions require exact canonical `authMode` values when checking the
zone-writer trust posture and Manager TLS material. It prevents direct or
retained `config.Config` values such as ` mtls ` or `MTLS` from being treated
as production-equivalent mTLS during preflight.

This is source-test evidence only. It does not prove live production Agent mTLS
reconnect, certificate revocation distribution, CA rollover, signing-key
custody/rotation, production service-manager behavior, multi-replica
continuity, clean-target frontend qualification, independent UAT, release, or
GA.

## Source

- Source commit:
  `d696955f6136106bd8d869d19d9c88dd9ac03b3e`
- Changed files:
  - `services/agent/internal/preflight/preflight.go`
    SHA-256 `24a300b2006068a4e1b2c3ad2f3cf5ecacf8f7348b2dbb07660aa227b2414e55`
  - `services/agent/internal/preflight/preflight_test.go`
    SHA-256 `4812df9bcfd135ab557196f2fe33205b72e630a411d272b0fde3915d17b386fe`

## Expected-Red

Before the implementation, the new Dockerized regressions failed because
padded or uppercase `AuthMode` values were accepted far enough to probe the
zone-writer socket or load default mTLS certificate paths:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/internal/preflight/preflight_test.go &&
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/preflight -run 'TestZoneWriterGatewayCheckRejectsNonExactAuthMode|TestManagerReachableWithConfigRejectsNonExactAuthModeBeforeTLSMaterial' -count=1 -v
```

Observed failures:

- `TestZoneWriterGatewayCheckRejectsNonExactAuthMode` returned
  `gateway probe failed` instead of the fail-closed auth-mode result.
- `TestManagerReachableWithConfigRejectsNonExactAuthModeBeforeTLSMaterial`
  tried to load missing `manager-ca.pem` material instead of rejecting the
  malformed auth mode first.

## Verification

After the implementation, verification passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/internal/preflight/preflight.go services/agent/internal/preflight/preflight_test.go
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/preflight -run 'TestZoneWriterGatewayCheck(RejectsNonExactAuthMode|RequiresFencedTrustPolicy|FailsWhenEnabledSocketUnavailable|UsesProtocolProbeOnly)|TestManagerReachableWithConfig(RejectsNonExactAuthModeBeforeTLSMaterial|FailsClosedForRequiredMTLSMaterial|ValidatesConfiguredCA)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/preflight ./internal/config -run 'Test(ZoneWriterGatewayCheck|ManagerReachable|LoadRejectsWhitespaceMutatedMode|LoadProductionRuntimeProfile|LoadRejectsWhitespaceMutatedSecurityBoolean|LoadRejectsPartiallyConfiguredZoneWriter)' -count=1 -v
make test-agent
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

Cleanup audit found no generated Python cache, coverage, air-gap work/bundle
directories, or project-scoped HexDNS/lab Docker containers or volumes.
