---
title: Agent state directory config exactness evidence
status: Review
owner: Security Engineer
---

# Agent State Directory Config Exactness Evidence

## Scope

This bounded HDNS-B0013/HDNS-S005 slice makes Agent command-side `stateDir`
handling exact before local Agent state, staged configuration, rollback state or
default certificate material paths can be read or mutated.

Direct or retained `config.Config` values such as a padded absolute
`StateDir="/tmp/agent-state "` can no longer bypass `config.Load` validation and
drive manual apply, manual rollback or default mTLS material path resolution.
Manual apply and rollback now fail before local activation mutation when the
state directory is whitespace-padded, relative, control-bearing, non-canonical
or root.

This is source-test evidence only. It does not prove live production Agent mTLS
reconnect, certificate revocation distribution, CA rollover, signing-key
custody/rotation, production service-manager behavior, multi-replica
continuity, clean-target frontend qualification, independent UAT, release, or
GA.

## Source

- Source commit:
  `34fe525899d250a70e9af35368ac6d23540e1423`
- Changed files:
  - `services/agent/cmd/hexdns-agent/main.go`
    SHA-256 `c48386c756a465a8d7fcbc582a904b52a4fcf259907642fa844f66d446c3f8d7`
  - `services/agent/cmd/hexdns-agent/main_test.go`
    SHA-256 `697162cd3de4470544e0afebe68a97bb4ff9c3c8d82acc44d81a167d467935dd`

## Expected-Red

Before implementation, the Dockerized Agent command regressions failed because
malformed direct `stateDir` config was not rejected exactly:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/main_test.go &&
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'Test(ManualApplyRejectsMalformedStateDirBeforeMutation|ManualRollbackRejectsMalformedStateDirBeforeMutation|CertPathsRejectMalformedStateDirBeforeDefaultMaterial)' -count=1 -v
```

Observed failures:

- `cmdApply` returned success and promoted a staged config from a padded
  absolute state directory.
- `cmdRollback` returned success and restored the previous config from a padded
  absolute state directory.
- `certPathsForExactConfig` returned default certificate material paths for
  malformed `StateDir=" \t"` instead of rejecting the state directory boundary.

## Verification

After implementation, verification passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/main.go services/agent/cmd/hexdns-agent/main_test.go
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'Test(ManualApplyRejectsMalformedStateDirBeforeMutation|ManualRollbackRejectsMalformedStateDirBeforeMutation|CertPathsRejectMalformedStateDirBeforeDefaultMaterial)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent ./internal/config ./internal/state ./internal/apply -run 'Test(Manual(ApplyRejectsMalformedStateDirBeforeMutation|ApplyRejectsMalformedDNSProbeFileBeforeMutation|ApplyDoesNotMutateWithoutRequiredDNSProbe|DryRunDoesNotRequireDNSProbeConfiguration|RollbackRejectsMalformedStateDirBeforeMutation|RollbackRequiresRollbackPermission|RollbackReloadsRestoredGeneration)|CertPathsRejectMalformedStateDirBeforeDefaultMaterial|RunAgentFailsBeforeServingWhenRequiredMTLSMaterialIsMissing|OperationalMTLSClientFailsClosedOnInvalidMaterial|LoadRejectsMalformedStateDir|State|Promote|Rollback)' -count=1 -v
make test-agent
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

Cleanup audit after the source commit found no generated Python cache,
coverage, air-gap work/bundle directories, lab directories, or project-scoped
HexDNS/lab Docker containers, volumes or networks.
