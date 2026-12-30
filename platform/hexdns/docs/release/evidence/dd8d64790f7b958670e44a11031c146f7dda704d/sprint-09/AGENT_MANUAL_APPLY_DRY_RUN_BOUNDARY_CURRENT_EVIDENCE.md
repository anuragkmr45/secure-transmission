---
title: Agent manual apply dry-run boundary evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013, HDNS-S005]
---

# Agent Manual Apply Dry-Run Boundary Evidence

Source commit: `ee0318b013ae6c01052c0c9b8f9e5c3905743293`

## Summary

The Agent `apply` command now keeps `allowApply=false` dry runs side-effect
free at the service boundary. A dry run can still validate the staged
configuration and report `dry_run`, but it no longer runs configured service
reload/status actions or DNS probes unless staged promotion actually succeeds.

This closes a command-path mutation gap where `PromoteStaged` correctly avoided
filesystem promotion, while the surrounding command still executed service
actions for a configured role.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/agent/cmd/hexdns-agent/main.go` | `802888db48dd92d5f73a24a0a5889fe4563c94ba692295a0e29438c4525ac202` |
| `services/agent/cmd/hexdns-agent/main_test.go` | `9dc76b3a3bccfc1ee04965a8940528b201ce7431b8f4b5481f7f0ad9e7d5a488` |

## Expected-Red Proof

Before the implementation, the focused Dockerized regression failed because
manual apply returned `dry_run` while still running command-backed service
reload and status actions:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestManualDryRunDoesNotRunServiceActions -count=1 -v
```

Result: expected failure. The command output included `serviceActions` with
successful `reload` and `status` entries, and the service-action log was
created.

## Verification

Passed after the fix:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'TestManual(DryRunDoesNotRunServiceActions|DryRunDoesNotRequireDNSProbeConfiguration|ApplyDoesNotMutateWithoutRequiredDNSProbe|Rollback)' -count=1 -v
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
behavior, live rollback or dry-run drill behavior against
PowerDNS/Unbound/dnsdist, rollback-resistant multi-replica state, independent
QA/UAT, clean-target `HDNS-T0398`, release, production acceptance, or GA
readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
