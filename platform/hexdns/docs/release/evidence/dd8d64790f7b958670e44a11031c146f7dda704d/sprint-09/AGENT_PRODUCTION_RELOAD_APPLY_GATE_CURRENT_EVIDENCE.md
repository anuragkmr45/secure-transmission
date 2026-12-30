---
title: Agent production reload apply gate evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013, HDNS-S005]
---

# Agent Production Reload Apply Gate Evidence

Source commit: `241a2474729ed4e551c2e98a4cdd25cbb28f5b93`

## Summary

The Agent production runtime profile now rejects service reload activation unless
the guarded apply path is enabled. A production profile may still enable systemd
service reload, but only when `allowApply=true` and the existing production
apply gate is complete: fenced zone-writer path, signed desired-state
verification, desired-state expiry enforcement, zone delivery fences, health
gate, DNS probes, required probe success, and probe-error fail-closed behavior.

This prevents a production Agent from accepting an operational service-mutation
path while DNS apply and observation controls remain disabled.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/agent/internal/config/config.go` | `07a7b9d0afd58f2863c3eab4bb0c2eaf2927a6517959c8ad145442be5066408a` |
| `services/agent/internal/config/config_test.go` | `52899dc55af070bd8bf3630573da20cbb4dc756a1d66ca61e3d1ab1f9ef91945` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/config -run 'TestLoadProductionRuntimeProfile(RequiresSecurityControls|RequiresApplyObservationGate)$' -count=1 -v` failed because `serviceController=systemd` plus `allowServiceReload=true` was accepted without `allowApply=true`.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/config -run 'TestLoadProductionRuntimeProfile(RequiresSecurityControls|RequiresApplyObservationGate)$' -count=1 -v`
- `make test-agent`
- `make fmt-check`
- `python3 scripts/quality/validate_tracker.py`
- `make docs-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

The HexShield integration-candidate checker passed without a manifest repin
because the changed Agent production-profile config files are outside the
candidate material paths.

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `hexdns`, `lab`, `manager-api`, `acme`, or `hexshield` Docker
containers, volumes, networks, or images.

## Remaining Gates

This is bounded Agent production-profile source-test hardening only. It does
not prove live production Agent mTLS reconnect behavior, external signing-key
custody or rotation, CA rollover, production service manager behavior,
independent QA/UAT, clean-target `HDNS-T0398`, release, production acceptance,
or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
