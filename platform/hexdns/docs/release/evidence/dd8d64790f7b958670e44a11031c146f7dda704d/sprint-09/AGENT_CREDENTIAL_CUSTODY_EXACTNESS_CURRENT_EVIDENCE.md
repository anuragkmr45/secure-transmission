---
title: Agent credential custody exactness evidence
status: Review
owner: Security Engineer
---

# Agent Credential Custody Exactness Evidence

## Scope

This bounded HDNS-B0013/HDNS-S005 slice makes Agent command-side credential
custody interpretation match `config.Load` exactness for direct or retained
`config.Config` values.

Enrollment, state loading and credential rotation now reject malformed
`nodeCredential` and `nodeCredentialFile` values instead of trimming or
silently treating malformed file custody as absent. A whitespace-only
`nodeCredentialFile` can no longer cause enrollment to contact Manager and then
persist a state-owned node credential instead of protected file-custody
metadata. State loading and rotation also fail closed for whitespace-only,
padded, control-character, relative or non-canonical credential-file paths.

This is source-test evidence only. It does not prove live production Agent mTLS
reconnect, certificate revocation distribution, CA rollover, signing-key
custody/rotation, production service-manager behavior, multi-replica
continuity, clean-target frontend qualification, independent UAT, release, or
GA.

## Source

- Source commit:
  `20ba7f63365c14e6ed2e90b4c42bbf0d3da40948`
- Changed files:
  - `services/agent/cmd/hexdns-agent/main.go`
    SHA-256 `5ed5a57ea2d4da2494c92db870dd4b6ca897536ee4b85edfa7059391492b677c`
  - `services/agent/cmd/hexdns-agent/credential_rotation.go`
    SHA-256 `30a8e384ab43ec77ae1a600740fa32385f8ff0004f86a31617ee618e71ba7081`
  - `services/agent/cmd/hexdns-agent/credential_rotation_test.go`
    SHA-256 `698c1fbce64e761b526c6fa9375da2ce1cb4d76a12bd048b2bb13f4ce4b5fd1f`

## Expected-Red

Before implementation, the Dockerized enrollment regression failed because a
whitespace-only credential-file path was treated as absent and enrollment
contacted Manager:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/credential_rotation_test.go &&
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestEnrollRejectsWhitespaceOnlyCredentialFileBeforeRequest -count=1 -v
```

Observed failure:

- `cmdEnroll` returned the test Manager response error
  `manager response contains duplicate or invalid JSON fields: EOF` instead of
  rejecting `nodeCredentialFile=" \t"` before request.

## Verification

After implementation, verification passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/main.go services/agent/cmd/hexdns-agent/credential_rotation.go services/agent/cmd/hexdns-agent/credential_rotation_test.go
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'TestEnrollRejectsWhitespaceOnlyCredentialFileBeforeRequest|TestLoadStateWithConfigCredentialRejectsMalformedCredentialCustody|TestRotateAgentCredential(UpdatesExternalCredentialFile|RejectsUnsafeExternalCredentialFileBeforeRequest|RejectsConfigCredentialOverride)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent ./internal/config -run 'Test(Enroll|RotateAgentCredential|LoadStateWithConfigCredential|LoadAcceptsNodeCredentialFile|LoadRejectsWhitespaceMutatedCredential|LoadRejectsWhitespaceOnlyPathEnvironment|LoadRejectsMalformedCredentialText)' -count=1 -v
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
