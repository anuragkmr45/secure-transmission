# Agent Enrollment Credential Client Guard Evidence

Date: 2026-07-30
Source commit: c1a99ee68c3ba2833c5ab7b837597b3da96774b4
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The Agent enrollment client now rejects malformed Manager-supplied node
credentials before returning an enrollment result to any caller. This moves the
fail-closed boundary below `cmdEnroll`, so padded, control-bearing, or overlong
replacement bearer credentials cannot be treated as a successful enrollment
response by reusable client consumers.

## Reviewed File Hashes

- `services/agent/internal/enrollment/enrollment.go`:
  `2fb1c461614749016f15913328d5478e330daeb4808d613f7f24f653ae27232f`
- `services/agent/internal/enrollment/enrollment_test.go`:
  `53da281b4d7a26e3f263ce4935a040f7c00bca8aa5094cdd3d244b20c93860f0`

## Verification

Expected red before implementation:

```bash
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^TestEnrollRejectsMalformedManagerNodeCredential$' -count=1 -v
```

Failed because `Client.Enroll` returned `nil` error for padded,
control-bearing, and overlong Manager node credentials.

Passing checks after implementation:

```bash
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestEnrollRejectsMalformedManagerNodeCredential|TestRotateCredentialUsesBodylessBearerContract|TestRotateCredentialRequiresReplacementExpiry)$' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run '^(TestEnrollRejectsMalformedNodeCredentialBeforeStatePersistence|TestEnrollWritesExternalCredentialFileAndMetadataOnlyState|TestEnrollUsesManagerNodeCredentialExpiry|TestRotateAgentCredentialPersistsReplacementAndExpiry)$' -count=1 -v
make test-agent
make fmt-check
make secret-scan
git diff --check
```

`make docs-check` failed before this evidence sync only on reviewed material
hash drift for the two touched enrollment files.

Cleanup before the source commit found no generated cache files and no
project-scoped HexDNS Docker containers, volumes, or networks.

## Limits

This is bounded HDNS-B0013/S005 Agent enrollment client source-test hardening
only. It does not prove production Agent mTLS reconnect, external signing-key
custody or rotation, CA rollover, rollback-resistant multi-replica Agent state,
production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398,
external acceptance, UAT, release, or GA.
