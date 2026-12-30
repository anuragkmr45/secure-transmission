# Agent Production Credential Rotation Requirement Evidence

Date: 2026-07-26
Source commit: 84638e56513cdfbdf6f528859214b3abd4fac3a9
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Production Agent runtime configuration now rejects disabled node bearer
credential rotation. This prevents a production profile from retaining
Manager-issued bearer credential expiry metadata while opting out of the
bounded local rotation scheduler.

## Evidence

- `services/agent/internal/config/config.go` now fails production-profile
  validation when `nodeCredentialRotationEnabled=false`.
- `services/agent/internal/config/config_test.go` covers rejection through both
  JSON configuration and `HEXDNS_AGENT_NODE_CREDENTIAL_ROTATION_ENABLED=false`
  environment override.
- The existing production-profile tests still accept the secure production
  posture with mTLS, certificate renewal, certificate key rotation, signed
  desired-state verification, expiry enforcement, and zone delivery fences.

## Reviewed Hashes

- `services/agent/internal/config/config.go`:
  `e99bf53b0fa999cc0928b3d00cab324e907e731acd1e242896705c7b705b653e`
- `services/agent/internal/config/config_test.go`:
  `b4624597ef4d1fb2a51bcf5bf729ae2890298d06eb0732fd9665ffc7ec352fa9`

## Verification

Executed in this worktree:

```bash
docker run --rm -v /Users/anuragkumar/Desktop/hexdns/services/agent:/workspace -w /workspace golang:1.22-alpine go test ./internal/config -run 'TestLoadProductionRuntimeProfile(RequiresSecurityControls|RejectsDisabledNodeCredentialRotationEnv)|TestLoadBoundsNodeCredentialRotationConfiguration' -count=1 -v
make test-agent
make fmt-check
make docs-check
make contract-check-strict
make tracker-check
make secret-scan
python3 scripts/quality/update_active_execution_index.py
git diff --check
```

## Limits

This is bounded Agent production configuration fail-closed evidence only. It
does not prove live production mTLS reconnect, revocation distribution,
signing-key custody/rotation, CA rollover, workload-certificate lifecycle,
multi-replica continuity, independent QA/UAT, release, or GA. `HDNS-B0013`
remains In Progress.
