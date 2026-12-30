# Agent Node Identity Client Guard Current Evidence

Date: 2026-07-30

Source commit: `9180a841545863a5d5db045b955f026fbe563413`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Scope

This bounded HDNS-B0013/S005 slice hardens the reusable Agent enrollment client boundary for Manager-supplied node identity metadata.

`Client.Enroll` and `Client.RotateCredential` now reject missing or malformed Manager `node.id` values before returning success to any caller. The accepted node identity shape is exact, non-empty, bounded to 128 bytes, free of path separators and control characters, and limited to alphanumeric plus `-`, `_`, and `.`. The existing command enrollment and rotation persistence guards now reuse the same shared client-side validator.

This does not prove production Agent mTLS reconnect, external signing-key custody or rotation, CA rollover, rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior, independent DNS observation, clean-target HDNS-T0398, UAT, release, or GA.

## Reviewed Source Hashes

- `services/agent/internal/enrollment/enrollment.go` sha256 `27869fad7997fbaea988fbcf4359b684b4812155794f42872d00c3bee7244628`
- `services/agent/internal/enrollment/enrollment_test.go` sha256 `458a2a9c60b71faf87f8759698ec1d25d885816ee15938cf53ab17b0df819739`
- `services/agent/cmd/hexdns-agent/main.go` sha256 `ea308064f2362d0f5f888aa767b1408b857fa7f198e0d89a9ab3f750a087232a`
- `services/agent/cmd/hexdns-agent/credential_rotation.go` sha256 `9f4aa2ceade6e48f7aaa70d439fc158a1c36f2071099ee6dd89c7e60eaba9239`

## Verification

Expected-red focused Dockerized client regression failed before implementation because malformed Manager `node.id` values returned nil error from both enrollment and rotation:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestEnrollRejectsMalformedManagerNodeIdentity|TestRotateCredentialRejectsMalformedManagerNodeIdentity)$' -count=1 -v
```

Focused Dockerized client boundary tests passed after implementation:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestEnrollRejectsMalformedManagerNodeIdentity|TestRotateCredentialRejectsMalformedManagerNodeIdentity|TestEnrollRejectsMalformedManagerCredentialPrefix|TestRotateCredentialRejectsMalformedManagerCredentialPrefix)$' -count=1 -v
```

Adjacent Dockerized package and command persistence tests passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run '^(TestEnrollRejectsMalformedNodeIDBeforeStatePersistence|TestRotateAgentCredentialRejectsMismatchedManagerNodeBeforePersistence)$' -count=1 -v
```

Agent subsystem gate passed:

```text
make test-agent
```

Source gates before evidence sync passed:

```text
make fmt-check
make tracker-check
make secret-scan
git diff --check
```

`make docs-check` before this evidence sync failed only because the reviewed material hashes for the four touched Agent source/test files changed.

## Cleanup

Post-source cleanup audit found no generated Python cache, coverage output, `.DS_Store`, Go test binaries, or project-scoped HexDNS Docker containers, volumes, or networks.
