# Agent Credential Rotation Expiry Client Guard Current Evidence

Date: 2026-07-30

Source commit: `17f311ce8b10241ce7c0cad16e05d8e7d4300be1`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Scope

This bounded HDNS-B0013/S005 slice hardens the reusable Agent credential-rotation client boundary for Manager-supplied credential lease metadata.

`Client.RotateCredential` now rejects Manager rotation responses whose replacement `credentialExpiresAt` is not strictly later than `previousCredentialExpiresAt`. This prevents same-instant or backwards replacement leases from being returned as successful rotation metadata by the reusable client.

This does not prove production Agent mTLS reconnect, external signing-key custody or rotation, CA rollover, rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior, independent DNS observation, clean-target HDNS-T0398, UAT, release, or GA.

## Reviewed Source Hashes

- `services/agent/internal/enrollment/enrollment.go` sha256 `eee67b6936822e8885452de49bc524d925d99ef13eb58d5ce2c352f009e7ded2`
- `services/agent/internal/enrollment/enrollment_test.go` sha256 `25ebd4942a62a68f784f5e3c1089eb85d19910cbde118700f83c503f4ced8619`

## Verification

Expected-red focused Dockerized client regression failed before implementation because same-instant and earlier replacement expiries returned nil error:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestRotateCredentialRejectsNonAdvancingManagerExpiry$' -count=1 -v
```

Focused and adjacent Dockerized credential-rotation client tests passed after implementation:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestRotateCredentialRejectsNonAdvancingManagerExpiry|TestRotateCredentialUsesBodylessBearerContract|TestRotateCredentialRequiresReplacementExpiry|TestRotateCredentialRejectsMalformedManagerNodeIdentity|TestRotateCredentialRejectsMalformedManagerCredentialPrefix)$' -count=1 -v
```

Adjacent Dockerized package and Agent subsystem gates passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1
make test-agent
```

Source gates before evidence sync passed:

```text
make fmt-check
make tracker-check
make secret-scan
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make contract-check-strict
```

`make docs-check` before this evidence sync failed only because the reviewed material hashes for the two touched Agent enrollment files changed.

## Cleanup

Post-source cleanup audit found no generated Python cache, coverage output, `.DS_Store`, Go test binaries, or project-scoped HexDNS Docker containers, volumes, or networks.
