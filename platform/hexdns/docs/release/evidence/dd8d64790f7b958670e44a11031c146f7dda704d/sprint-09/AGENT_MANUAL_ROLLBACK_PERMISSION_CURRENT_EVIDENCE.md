---
title: Agent manual rollback permission evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013, HDNS-S005]
---

# Agent Manual Rollback Permission Evidence

Source commit: `1121e336eeacda5f567a5f3e57eb805bfbb66f4e`

## Summary

The Agent `rollback` command now refuses to restore `previous/` when
`allowRollback=false`. This closes a local command-path gap where automatic
rollback was configuration-gated, but an operator or automation invoking the
manual rollback subcommand could still mutate active Agent configuration state.

The command returns a failed JSON response and exits with an error before
calling the filesystem rollback primitive, leaving `active/` and
`last-known-good` pinned to the current generation.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/agent/cmd/hexdns-agent/main.go` | `e63b470273e933ebf6c8c4f4b86f7bfce37b356890320564fe29832d97830059` |
| `services/agent/cmd/hexdns-agent/main_test.go` | `f1e9c7b5c8ef7dbe68239e2a1ff1892c7a15f89fc476b92fbf9d948fd073f3ce` |

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because
`cmdRollback` restored `v1` as active even though `allowRollback=false`:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestManualRollbackRequiresRollbackPermission -count=1 -v
```

Result: expected failure. The command returned rollback status `succeeded`,
changed `active/` from `v2` to `v1`, and rewrote `last-known-good`.

## Verification

Passed after the fix:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'TestManualRollbackRequiresRollbackPermission|TestRollbackAfterHealthFailure|TestManualApply' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -count=1
make test-agent
make fmt-check
python3 scripts/quality/validate_tracker.py
make docs-check
make secret-scan
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
python3 scripts/quality/check_hexshield_contract_candidate.py
```

Result: pass. The HexShield integration-candidate checker passed without
manifest repin because the changed Agent command files are outside the
candidate material paths.

## Remaining Gates

This is bounded HDNS-B0013/S005 Agent command-path source-test hardening only.
It does not prove live production Agent mTLS reconnect behavior, external
signing-key custody or rotation, CA rollover, production service-manager
behavior, live rollback drill behavior, rollback-resistant state across
multi-replica failure, independent QA/UAT, clean-target `HDNS-T0398`, release,
production acceptance, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In
Progress.
