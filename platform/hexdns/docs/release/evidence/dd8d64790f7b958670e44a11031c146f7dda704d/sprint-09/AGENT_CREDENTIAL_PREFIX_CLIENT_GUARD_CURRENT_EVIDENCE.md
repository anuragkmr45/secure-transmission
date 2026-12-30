# Agent Credential Prefix Client Guard Current Evidence

Date: 2026-07-30

Source commit: `73c40192e5dbd0245a53cb512ed8911699a127ea`

Classification: `IMPLEMENTED_NOT_RUNTIME_VERIFIED`

## Scope

This bounded HDNS-B0013/S005 slice hardens the reusable Agent enrollment client boundary for Manager-supplied node credential metadata.

`Client.Enroll` and `Client.RotateCredential` now reject missing or malformed Manager `credentialPrefix` values before returning success to any caller. The accepted prefix shape is exact, non-empty, canonical UTF-8, bounded to 128 bytes, free of control characters, and limited to alphanumeric plus `-`, `_`, and `.`. The existing command enrollment and rotation persistence guards now reuse the shared client-side validator.

This does not prove production Agent mTLS reconnect, external signing-key custody or rotation, CA rollover, rollback-resistant multi-replica Agent state, production PowerDNS/VIP behavior, independent DNS observation, clean-target HDNS-T0398, UAT, release, or GA.

## Reviewed Source Hashes

- `services/agent/internal/enrollment/enrollment.go` sha256 `7799149117d5e65872122bb4c0508d8840fd87d9faf6407eb80581b303e4e7ff`
- `services/agent/internal/enrollment/enrollment_test.go` sha256 `8d0e64f136d1c4e1f780feb532ce772121624c27001f7be8f08fec9e68938290`
- `services/agent/cmd/hexdns-agent/main.go` sha256 `c57299ddfff930208d1dc5e424bc6ff99bff1b322de803c8a5da1ad6eee925d1`
- `services/agent/cmd/hexdns-agent/credential_rotation.go` sha256 `3158db6cfbc0fe93dd4a79495891cff7ae0ab27ec104c79aa7e808c5f44c4057`

## Verification

Focused Dockerized client boundary tests passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -run '^(TestEnrollRejectsMalformedManagerCredentialPrefix|TestRotateCredentialRejectsMalformedManagerCredentialPrefix|TestEnrollRejectsMalformedManagerNodeCredential|TestRotateCredentialUsesBodylessBearerContract|TestRotateCredentialRequiresReplacementExpiry)$' -count=1 -v
```

Adjacent Dockerized package and command persistence tests passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./internal/enrollment -count=1
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run '^(TestEnrollRejectsMalformedCredentialPrefixBeforeStatePersistence|TestEnrollRejectsMalformedNodeCredentialBeforeStatePersistence|TestEnrollWritesExternalCredentialFileAndMetadataOnlyState|TestRotateAgentCredentialPersistsReplacementAndExpiry|TestRotateAgentCredentialUpdatesExternalCredentialFile|TestRotateAgentCredentialRejectsMismatchedManagerNodeBeforePersistence|TestRotateAgentCredentialRejectsReusedReplacementBeforePersistence|TestRotateAgentCredentialRejectsReplacementExpiryBeforeOverlap)$' -count=1 -v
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

## Notes

The regression tests were added in the same implementation pass and were not separately preserved as a pre-fix expected-red command. The passing tests now lock the client boundary behavior for future changes.
