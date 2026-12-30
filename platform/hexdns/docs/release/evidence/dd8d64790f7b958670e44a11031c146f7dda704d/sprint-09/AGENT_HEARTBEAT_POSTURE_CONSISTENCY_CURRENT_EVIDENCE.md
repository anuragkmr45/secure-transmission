---
title: Agent heartbeat posture consistency evidence
status: current-worktree evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013]
---

# Agent Heartbeat Posture Consistency Evidence

Current source `b2d2ddf7c52fb71815c46c7c79fcb7e6d3010cb4` makes Manager reject
internally contradictory Agent heartbeat security posture metadata before storing
heartbeat telemetry.

The Manager now rejects heartbeat metadata that reports:

- `authMode=mtls` with `allowInsecureHTTP=true`
- `authMode=mtls` with `requireMTLS=false`
- `zoneWriterEnabled=true` with non-mTLS authentication mode
- `zoneWriterEnabled=true` with `requireMTLS=false`

The existing allow-listed metadata contract remains intact. Older or partial
heartbeats can still omit these posture fields; the new guard only rejects
contradictions among fields that are actually reported.

## Verification

- PASS: focused Dockerized heartbeat posture regression:
  `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run TestAgentHeartbeatRejectsUnsupportedSecurityPostureMetadata -count=1 -v`
- PASS: `make test-manager`
- PASS: `make contract-check-strict`
- PASS: `make fmt-check`
- PASS: `make secret-scan`
- PASS: `git diff --check`
- PASS: `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/check_hexshield_contract_candidate.py`

## Remaining Gates

This is bounded Manager API source and test evidence only. It does not prove live
production mTLS reconnect, revocation distribution, signing-key custody or
rotation ceremony, CA rollover, workload-certificate lifecycle, multi-replica
continuity, independent QA/UAT, release, or GA readiness. `HDNS-B0013` remains
In Progress.
