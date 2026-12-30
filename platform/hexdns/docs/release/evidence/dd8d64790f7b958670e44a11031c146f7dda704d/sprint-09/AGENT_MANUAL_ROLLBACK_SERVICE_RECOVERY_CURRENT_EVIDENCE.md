---
title: Agent manual rollback service recovery evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013, HDNS-S005]
---

# Agent Manual Rollback Service Recovery Evidence

Source commit: `4d033d74429f90c0d2ba5c2cf19ae4b585235d75`

## Summary

The Agent `rollback` command now reuses the same recovery boundary as
health-gated automatic rollback. When service reload is enabled, manual rollback
restores `previous/` as `active/`, runs the configured service reload and status
checks for the Agent roles, reports those service actions in command output, and
returns an error if service recovery fails.

This prevents a command-line rollback from leaving the filesystem on the
restored generation while an already-running DNS daemon continues serving the
generation that was meant to be rolled back.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/agent/cmd/hexdns-agent/main.go` | `895fd55cdbdec158ee10b6d83378332dc4353629a595fc272bbcd28339beecc3` |
| `services/agent/cmd/hexdns-agent/main_test.go` | `5bcdc57d495a552c653bf216153f38988dba285e686e82976651a757a7527272` |

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because
manual rollback restored `v1` as active but did not run the configured service
reload or status command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestManualRollbackReloadsRestoredGeneration -count=1 -v
```

Result: expected failure. The service-action log was absent after rollback.

## Verification

Passed after the fix:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'TestManualRollback(RequiresRollbackPermission|ReloadsRestoredGeneration)|TestRollbackAfterHealthFailure' -count=1 -v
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
behavior, live rollback drill behavior against PowerDNS/Unbound/dnsdist,
rollback-resistant multi-replica state, independent QA/UAT, clean-target
`HDNS-T0398`, release, production acceptance, or GA readiness. `HDNS-B0013` and
`HDNS-S005` remain In Progress.
