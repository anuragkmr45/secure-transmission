---
title: Agent TLS material config exactness evidence
status: Review
owner: Security Engineer
---

# Agent TLS Material Config Exactness Evidence

## Scope

This bounded HDNS-B0013/HDNS-S005 slice makes Agent command-side TLS material
configuration exact before Manager clients, enrollment, certificate commands,
renewal and heartbeat certificate metadata paths interpret custom CA,
certificate or key files.

Direct or retained `config.Config` values such as `CACertPath=" \t"` can no
longer be trimmed into absence by bearer-mode client construction or forwarded
to certificate operations as malformed path text. Optional TLS material paths
now fail closed when they are whitespace-only, padded, control-bearing,
relative or non-canonical, matching the exactness already enforced by
`config.Load`.

This is source-test evidence only. It does not prove live production Agent mTLS
reconnect, certificate revocation distribution, CA rollover, signing-key
custody/rotation, production service-manager behavior, multi-replica
continuity, clean-target frontend qualification, independent UAT, release, or
GA.

## Source

- Source commit:
  `8c36b0054e3470dad2a7aa9e32a437b355f35398`
- Changed files:
  - `services/agent/cmd/hexdns-agent/main.go`
    SHA-256 `b1094d0ce8ea5669becd6853ccfade8ce9a00a15c97ee2f0846d88ab099808da`
  - `services/agent/cmd/hexdns-agent/main_test.go`
    SHA-256 `f5ffc7f9b96da1a5d61d259b11041153d0e1aa25109fecec629060e20526dbcd`

## Expected-Red

Before implementation, the Dockerized command-client regression failed because
both operational and enrollment bearer clients accepted whitespace-only TLS
material as absent:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/main_test.go &&
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestCommandClientsRejectWhitespaceOnlyTLSMaterialPath -count=1 -v
```

Observed failure:

- `operationalClientForConfig` returned `<nil>` error for
  `AuthMode="bearer"` and `CACertPath=" \t"`.
- `enrollmentClientForConfig` returned `<nil>` error for the same malformed
  direct TLS material config.

## Verification

After implementation, verification passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/main.go services/agent/cmd/hexdns-agent/main_test.go
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestCommandClientsRejectWhitespaceOnlyTLSMaterialPath -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent ./internal/config -run 'Test(CommandClientsRejectWhitespaceOnlyTLSMaterialPath|OperationalMTLSClientRejectsWhitespaceMutatedMaterialEnvPath|OperationalClientRejectsNonMTLSWhenRequired|OperationalClientRejectsMalformedAuthModes|OperationalClientUsesMTLSMaterial|EnrollmentClient|Renew|Cert|LoadRejectsWhitespaceMutatedTLSMaterialEnvironment|LoadRejectsMalformedTLSMaterialPathText)' -count=1 -v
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
