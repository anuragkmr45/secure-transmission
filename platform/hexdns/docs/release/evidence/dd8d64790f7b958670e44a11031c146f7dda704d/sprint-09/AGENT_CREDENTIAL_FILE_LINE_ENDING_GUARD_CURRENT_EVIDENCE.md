# Agent Credential File Line Ending Guard Evidence

updated_at: 2026-07-30T06:45:00+05:30
scope: HDNS-B0013, HDNS-S005
source_commit: 3c82828fe269d06b7c404fa5a8ca87eba6fec421

## Summary

The Agent now rejects node credential files that end with a bare carriage return. File custody still accepts an exact credential with no newline, one LF newline, or one CRLF newline, but a legacy bare-CR suffix is no longer normalized into a valid bearer credential.

## Reviewed Material

- `services/agent/cmd/hexdns-agent/credential_rotation.go` SHA-256 `145d071f07806796aabe111aa46dc19ef991468ff6509f3d2d5006595e7b2486`
- `services/agent/cmd/hexdns-agent/credential_rotation_test.go` SHA-256 `d6d059b07228f33c3f6870abbac90c04d5e6384ac21c5b3b14f72d7f67e72366`

## Verification

- Expected-red focused Dockerized Agent command regression failed before implementation because `readNodeCredentialFile` accepted `old-node-secret\r` as `old-node-secret`.
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run '^TestReadNodeCredentialFileRejectsBareCarriageReturnLineEnding$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run '^(TestReadNodeCredentialFileRejectsBareCarriageReturnLineEnding|TestLoadStateWithConfigCredentialRejectsSymlinkedCredentialFileBeforeRead|TestLoadStateWithConfigCredentialRejectsMalformedCredentialCustody|TestRotateAgentCredentialRejectsUnsafeExternalCredentialFileBeforeRequest|TestRotateAgentCredentialRejectsWritableCredentialDirectoryBeforeRequest|TestEnrollWritesExternalCredentialFileAndMetadataOnlyState|TestRotateAgentCredentialUsesExternalCredentialFile)$' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -count=1`
- `make test-agent`
- Source gates passed before evidence sync: `make fmt-check`, `make tracker-check`, `make secret-scan`, `git diff --check`, and `make contract-check-strict`.
- `make docs-check` failed before this evidence sync only on reviewed-hash drift for the two reviewed Agent credential-rotation files.
- Active-index validation was deferred until this evidence sync because the tracker CSV line-ending normalization changed the tracker hash after the previous generated-index commit.

## Limits

This is bounded HDNS-B0013/S005 Agent command source-test credential-file custody hardening only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody or rotation, CA rollover, workload-certificate lifecycle, rollback-resistant multi-replica Agent state, production PowerDNS/VIP/independent observer proof, clean-target HDNS-T0398, external acceptance, UAT, release, production, or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
