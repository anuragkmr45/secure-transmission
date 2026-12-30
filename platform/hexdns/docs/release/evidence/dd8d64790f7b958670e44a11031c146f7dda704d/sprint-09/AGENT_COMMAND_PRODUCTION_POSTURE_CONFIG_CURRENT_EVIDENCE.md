---
title: Agent command production posture config evidence
status: Review
owner: Security Engineer
---

# Agent Command Production Posture Config Evidence

## Scope

This bounded HDNS-B0013/HDNS-S005 slice makes Agent command-side production
runtime config posture validation reusable and enforces it before direct
`config.Config` values can drive Manager enrollment, reconciliation state
loading, manual apply, manual rollback, runtime startup or background
credential/certificate operations.

`config.Load` already rejected unsafe production profiles, but direct or
retained `config.Config` callers could bypass those checks. Manual apply could
promote a staged config with production runtime posture while health/probe or
writer controls were disabled, manual rollback could restore local state with
the same bypass, and enrollment could contact Manager before production
transport and identity posture were rejected.

This is source-test evidence only. It does not prove live production Agent mTLS
reconnect, certificate revocation distribution, CA rollover, signing-key
custody/rotation, production service-manager behavior, multi-replica
continuity, clean-target frontend qualification, independent UAT, release, or
GA.

## Source

- Source commit:
  `64bb4f59e82ab6dcaa08aa4f9e211b0ee07530f5`
- Changed files:
  - `services/agent/internal/config/config.go`
    SHA-256 `5e6ebb387e172303ba2fa0150546928f1c4c1b9869b722d77ec9a858bd019905`
  - `services/agent/cmd/hexdns-agent/main.go`
    SHA-256 `1ef77b57ea7dc282b69ca38810eac70f90671ae3f9c0ab42147061176872ccc7`
  - `services/agent/cmd/hexdns-agent/main_test.go`
    SHA-256 `dbce2617de42f393fc074c7f891016a50d1603b76ef6f1afe6d292f148e1e81b`
  - `services/agent/cmd/hexdns-agent/certificate_reconnect_test.go`
    SHA-256 `3c742656cd66c698d8462e613c5103538a1722044a1c4db4b7ed5dd34925da8a`

## Expected-Red

Before implementation, the Dockerized Agent command regressions failed because
direct production `config.Config` posture was not revalidated at command
boundaries:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/internal/config/config.go services/agent/cmd/hexdns-agent/main_test.go services/agent/cmd/hexdns-agent/certificate_reconnect_test.go &&
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'Test(ManualApplyRejectsDirectProductionPostureBeforeMutation|ManualRollbackRejectsDirectProductionPostureBeforeMutation|EnrollRejectsDirectProductionPostureBeforeManagerRequest)' -count=1 -v
```

Observed failures:

- `cmdApply` returned success and promoted a staged config with
  `runtimeProfile=production` while production guarded-apply controls were not
  present.
- `cmdRollback` returned success and restored the previous config with the same
  direct production-posture bypass.
- `cmdEnroll` contacted Manager and returned a later enrollment-response error
  instead of rejecting unsafe production transport/identity posture before the
  request.

## Verification

After implementation, verification passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/internal/config/config.go services/agent/cmd/hexdns-agent/main.go services/agent/cmd/hexdns-agent/main_test.go services/agent/cmd/hexdns-agent/certificate_reconnect_test.go
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'Test(ManualApplyRejectsDirectProductionPostureBeforeMutation|ManualRollbackRejectsDirectProductionPostureBeforeMutation|EnrollRejectsDirectProductionPostureBeforeManagerRequest)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent ./internal/config -run 'Test(LoadProductionRuntimeProfileRequiresSecurityControls|LoadRejectsMalformedStateDir|Manual(ApplyRejectsDirectProductionPostureBeforeMutation|ApplyRejectsMalformedStateDirBeforeMutation|ApplyRejectsMalformedDNSProbeFileBeforeMutation|ApplyDoesNotMutateWithoutRequiredDNSProbe|DryRunDoesNotRequireDNSProbeConfiguration|RollbackRejectsDirectProductionPostureBeforeMutation|RollbackRejectsMalformedStateDirBeforeMutation|RollbackRequiresRollbackPermission|RollbackReloadsRestoredGeneration)|Enroll(RejectsDirectProductionPostureBeforeManagerRequest|RejectsMalformedEnrollmentTokenBeforeManagerRequest|RejectsMalformedNodeCredentialBeforeStatePersistence|WritesExternalCredentialFileAndMetadataOnlyState)|RunAgentFailsBeforeServingWhenRequiredMTLSMaterialIsMissing|CertPathsRejectMalformedStateDirBeforeDefaultMaterial|AgentClientsRejectNonExactAuthModeBeforeTLSMaterial|PollOnce(DoesNotAcceptApplyWithoutRequiredDNSProbe|RejectsMalformedLocalProbeFileBeforeDesiredStateActivation|UsesDesiredStateActivationProbesWithoutLocalProbeFile|CanSucceedWithHealthGateExplicitlyDisabled))' -count=1 -v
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
