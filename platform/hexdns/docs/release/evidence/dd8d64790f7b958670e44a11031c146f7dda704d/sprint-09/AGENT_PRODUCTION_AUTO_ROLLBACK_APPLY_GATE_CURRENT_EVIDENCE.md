---
title: Agent production automatic rollback apply gate evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013, HDNS-S005]
---

# Agent Production Automatic Rollback Apply Gate Evidence

Source commit: `2e0e482968a2f6e08b853e039956d8d29e30827c`

## Summary

The Agent production runtime profile now rejects
`autoRollbackOnHealthFailure=true` unless `allowApply=true` is also active.
This keeps automatic local rollback inside the existing guarded production
apply path instead of allowing a production profile to opt into an automatic
filesystem/service recovery behavior while DNS apply and observation controls
are disabled.

When production automatic rollback is used with `allowApply=true`, the existing
production apply gate still requires the fenced zone-writer path, signed
desired-state verification, desired-state expiry enforcement, zone delivery
fences, health gate, DNS probes, required probe success, and probe-error
fail-closed behavior.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/config/config.go` | `07a7b9d0afd58f2863c3eab4bb0c2eaf2927a6517959c8ad145442be5066408a` |
| `services/agent/internal/config/config_test.go` | `52899dc55af070bd8bf3630573da20cbb4dc756a1d66ca61e3d1ab1f9ef91945` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/config -run 'TestLoadProductionRuntimeProfile(RequiresSecurityControls|RejectsConfigurableServiceActivationOverrides|RequiresApplyObservationGate)$' -count=1 -v` failed because file config and environment override forms of `autoRollbackOnHealthFailure=true` were accepted without `allowApply=true`.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/config -run 'TestLoadProductionRuntimeProfile(RequiresSecurityControls|RejectsConfigurableServiceActivationOverrides|RequiresApplyObservationGate)$' -count=1 -v`
- `make test-agent`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `hexdns`, `lab`, `manager-api`, `acme`, or `hexshield` Docker
containers, volumes, networks, or images.

## Remaining Gates

This is bounded Agent production-profile source-test hardening only. It does
not prove live production Agent mTLS reconnect behavior, external signing-key
custody or rotation, CA rollover, production service manager behavior,
production rollback drill behavior, independent QA/UAT, clean-target
`HDNS-T0398`, release, production acceptance, or GA readiness. `HDNS-B0013` and
`HDNS-S005` remain In Progress.
