---
title: Agent heartbeat guarded apply posture evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013, HDNS-S005]
---

# Agent Heartbeat Guarded Apply Posture Evidence

Source commit: `9237db7677b9a3ac30dd42d7d569b76a58b1346c`

## Summary

Agent heartbeat metadata now reports non-secret operational posture booleans for
guarded apply, service reload, service restart, health gate, automatic rollback,
required DNS probe success, and probe-error fail-closed behavior. The Manager
heartbeat ingestion closed schema accepts those fields and rejects production
posture that reports service restart, service reload without guarded apply,
automatic rollback without guarded apply, or production apply/zone-writer
posture without the required health and DNS probe controls.

The Manager OpenAPI `AgentHeartbeatSecurityPostureMetadata` schema documents
the same closed set of posture booleans, and the HexShield integration
candidate manifest is repinned to the reviewed source commit because Manager
OpenAPI is candidate material.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/agent/cmd/hexdns-agent/main.go` | `5a1a54f071dbd14f663ae7fa652fbba2de68d963ba5cc73a7e673105df9d6bb8` |
| `services/agent/cmd/hexdns-agent/main_test.go` | `7ddbeb3bed7173726eab5238684548f3a3d63d35143d4b1c5c71d38ea31ed050` |
| `services/agent/internal/diagnostics/diagnostics.go` | `041dfd5dd33214557d4a8f8a23e24b8a9713776cc112d9ff436372bade802f9b` |
| `services/manager-api/internal/api/node.go` | `3077b20a7f0c4e9604625ff8b5a0f4bcb227ffd63ec6cc4f9ff2baef75b7aa32` |
| `services/manager-api/internal/api/server_test.go` | `587525da997ae02dfa65014509735c7c13a85b2e4e47927b2c3a993dee7bd5c9` |
| `services/manager-api/openapi/openapi.yaml` | `b4f3b34d9f02d1c7f95cdbc3cd34bc135dde4e9545861d90f62c7a1da0d4c692` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `0facdaea96f3c47d947a4c78f5e3254a8cc24c81a647804d7bcbe8c1809d88c7` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestEnrollmentAndHeartbeatUseInjectedBuildIdentity -count=1 -v` failed because heartbeat metadata omitted the guarded apply posture booleans.
- `make contract-check-strict` failed after the OpenAPI edit and before manifest repin because the HexShield integration-candidate source pin was stale for `services/manager-api/openapi/openapi.yaml`.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestEnrollmentAndHeartbeatUseInjectedBuildIdentity -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestAgentHeartbeatRejectsUnsupportedSecurityPostureMetadata -count=1 -v`
- `make test-agent`
- `make test-manager`
- `make contract-check-strict`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

## Cleanup

Post-test cleanup audit found no audited transient workspace artifacts and no
project-scoped `hexdns`, `lab`, `manager-api`, `acme`, or `hexshield` Docker
containers, volumes, networks, or images.

## Remaining Gates

This is bounded Agent/Manager heartbeat posture and contract hardening only. It
does not prove live production Agent mTLS reconnect behavior, external
signing-key custody or rotation, CA rollover, production service manager or
rollback drill behavior, independent QA/UAT, clean-target `HDNS-T0398`,
release, production acceptance, or GA readiness. `HDNS-B0013` and `HDNS-S005`
remain In Progress.
