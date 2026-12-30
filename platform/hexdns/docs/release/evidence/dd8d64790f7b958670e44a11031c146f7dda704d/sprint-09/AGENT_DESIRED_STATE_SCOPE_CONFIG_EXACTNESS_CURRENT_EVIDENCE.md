---
title: Agent desired-state scope config exactness evidence
status: Review
owner: Security Engineer
---

# Agent Desired-State Scope Config Exactness Evidence

## Scope

This bounded HDNS-B0013/HDNS-S005 slice makes Agent signed desired-state
verification require exact configured environment and site values before it
compares them with signed desired-state metadata. Direct or retained
`config.Config` values such as ` lab` or `DC1 ` can no longer be trimmed into
matching the signed payload.

This aligns the runtime verifier with `config.Load`, which already rejects
whitespace-mutated `expectedEnvironment` and `site` configuration.

This is source-test evidence only. It does not prove live production Agent mTLS
reconnect, certificate revocation distribution, CA rollover, signing-key
custody/rotation, production service-manager behavior, multi-replica
continuity, clean-target frontend qualification, independent UAT, release, or
GA.

## Source

- Source commit:
  `4fd7f3112b15703768057f9982d8e1a9dc141264`
- Changed files:
  - `services/agent/cmd/hexdns-agent/main.go`
    SHA-256 `2ae02228049b12bf0aca80de8064062345638193d5b92114a54ba64abf1b2f11`
  - `services/agent/cmd/hexdns-agent/main_test.go`
    SHA-256 `c03f1a8174f75915be903ca72b0134a1a1c0d4411f1eac415e90df2cdf8e676f`

## Expected-Red

Before implementation, the Dockerized signed desired-state verifier regression
failed because a padded configured environment was trimmed and accepted as
matching the signed desired state:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/main_test.go &&
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestVerifyDesiredStateZoneDeliveryFencesRequireSignedExpiringPrimaryScope -count=1 -v
```

Observed failure:

- `verifyDesiredState` returned success for `ExpectedEnvironment=" lab"` when
  the signed desired-state environment was `lab`.

## Verification

After implementation, verification passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/main.go services/agent/cmd/hexdns-agent/main_test.go
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'TestVerifyDesiredState(ZoneDeliveryFencesRequireSignedExpiringPrimaryScope|ScopeRejectsMalformedIdentity)|TestPollOnceDoesNotAcceptApplyWithoutRequiredDNSProbe' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent ./internal/config -run 'Test(VerifyDesiredState|PollOnce|LoadRejectsWhitespaceMutatedMode|LoadRejectsConfiguredSite|LoadRejectsConfiguredRoles|LoadRejectsConfiguredHostname|LoadRejectsConfiguredNodeID)' -count=1 -v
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
