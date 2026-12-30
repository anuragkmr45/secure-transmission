---
title: Agent heartbeat rollback execution posture evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013, HDNS-S005]
---

# Agent Heartbeat Rollback Execution Posture Evidence

Source commit: `91e162774b1a8ed140e1dacc3db486dabcfd73e1`

## Summary

Agent heartbeat and diagnostics metadata now report
`allowRollbackEnabled` as a non-secret boolean beside `autoRollbackEnabled`.
Manager heartbeat ingestion accepts the closed-schema field and rejects
production heartbeats that claim `autoRollbackEnabled=true` without
`allowRollbackEnabled=true`.

This keeps durable Manager posture evidence aligned with the Agent runtime
rollback execution gate instead of persisting an automatic rollback claim that
lacks proof that rollback execution is enabled.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/agent/cmd/hexdns-agent/main.go` | `c51b696434c213846e69ad99a529bf605d81a9e1eb424efccc703f269b267be6` |
| `services/agent/cmd/hexdns-agent/main_test.go` | `4ed165e593124b84f503ad9164dd80f1e4bdaa47e12be922997fd923ad296a72` |
| `services/agent/internal/diagnostics/diagnostics.go` | `e34e22dce3664d73c8c071f88603cad840f1bfea467195bbf43fa809cc3db12d` |
| `services/manager-api/internal/api/node.go` | `30e6723910ebb25a503b2bf5d09721545c477d41d86e7d8f6aecaa8b0f6217fe` |
| `services/manager-api/internal/api/server_test.go` | `2091aee8db6f33e4e11f4852e32e8534f81227b2fe6e44cc671ff1f8642e2108` |
| `services/manager-api/openapi/openapi.yaml` | `b6adc9362cdc8cb5254477fdf23a0ecee3c1df453178b653c80350ae5283ae1c` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `083ec83969a90b9ef888812e6cccb86c21f8dd188c35ffb393788cf7510df15d` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestEnrollmentAndHeartbeatUseInjectedBuildIdentity -count=1 -v` failed because heartbeat metadata omitted `allowRollbackEnabled`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestAgentHeartbeatRejectsUnsupportedSecurityPostureMetadata -count=1 -v` failed because Manager accepted production `autoRollbackEnabled=true` without rollback execution posture and mutated node health.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestEnrollmentAndHeartbeatUseInjectedBuildIdentity -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestAgentHeartbeatRejectsUnsupportedSecurityPostureMetadata -count=1 -v`
- `make test-agent`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `make contract-check-strict`
- `python3 scripts/quality/check_hexshield_contract_candidate.py`

`make contract-check-strict` and
`python3 scripts/quality/check_hexshield_contract_candidate.py` first failed
with stale candidate material for `services/manager-api/openapi/openapi.yaml`.
After repinning `hexdns_commit_sha` to
`91e162774b1a8ed140e1dacc3db486dabcfd73e1`, both checks passed.

## Cleanup

Post-source cleanup audit found no audited transient workspace artifacts and no
project-scoped `hexdns`, `lab`, `manager-api`, `acme`, or `hexshield` Docker
containers, volumes, networks, or images.

## Remaining Gates

This is bounded Agent/Manager heartbeat posture and contract hardening only. It
does not prove live production Agent mTLS reconnect behavior, external
signing-key custody or rotation, CA rollover, production service manager or
rollback drill behavior, independent QA/UAT, clean-target `HDNS-T0398`,
release, production acceptance, or GA readiness. `HDNS-B0013` and `HDNS-S005`
remain In Progress.
