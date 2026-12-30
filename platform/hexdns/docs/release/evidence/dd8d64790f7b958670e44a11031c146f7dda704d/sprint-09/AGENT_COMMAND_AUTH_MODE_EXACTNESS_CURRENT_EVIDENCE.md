---
title: Agent command auth mode exactness evidence
status: Review
owner: Security Engineer
---

# Agent Command Auth Mode Exactness Evidence

## Scope

This bounded HDNS-B0013/HDNS-S005 slice makes the Agent command path require
exact canonical `authMode` values before operational Manager clients,
enrollment clients, renewed-identity reconnect checks, or enrollment
certificate requirements can treat a config as mTLS or auto mode.

This closes the direct-helper gap left after config loading: `config.Load`
already rejects whitespace/case-mutated modes, and the command helpers now
match that exact boundary for retained or directly constructed `config.Config`
values.

This is source-test evidence only. It does not prove live production Agent mTLS
reconnect, certificate revocation distribution, CA rollover, signing-key
custody/rotation, production service-manager behavior, multi-replica
continuity, clean-target frontend qualification, independent UAT, release, or
GA.

## Source

- Source commit:
  `b96179a1b177b15237e824cce987342a8503c92b`
- Changed files:
  - `services/agent/cmd/hexdns-agent/main.go`
    SHA-256 `50c5ecc4566cdda14f439613b64c964721108c2622d4ef89dc3f07d9a8c02080`
  - `services/agent/cmd/hexdns-agent/main_test.go`
    SHA-256 `b7659ac1c3d6007195ff57b25975dedc364454adf60d6bf94f10cb042cad62fb`

## Expected-Red

Before the implementation, the new Dockerized regression failed because
padded or uppercase modes were normalized by command helpers:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/main_test.go &&
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestAgentClientsRejectNonExactAuthModeBeforeTLSMaterial -count=1 -v
```

Observed failures:

- ` mtls ` and `MTLS` reached operational mTLS certificate identity reads.
- `Auto` returned a usable operational client instead of failing closed.

## Verification

After the implementation, verification passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/main.go services/agent/cmd/hexdns-agent/main_test.go
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'TestAgentClientsRejectNonExactAuthModeBeforeTLSMaterial|TestOperationalClientRejectsNonMTLSWhenRequired' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'Test(AgentClientsRejectNonExactAuthModeBeforeTLSMaterial|OperationalClientRejectsNonMTLSWhenRequired|OperationalMTLSClientRejectsWhitespaceMutatedMaterialEnvPath|Enroll|Renew|Certificate|Reconnect)' -count=1 -v
make test-agent
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

Cleanup audit found no generated Python cache, coverage, air-gap work/bundle
directories, or project-scoped HexDNS/lab Docker containers or volumes.
