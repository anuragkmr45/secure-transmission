---
title: Agent DNS probe file config exactness evidence
status: Review
owner: Security Engineer
---

# Agent DNS Probe File Config Exactness Evidence

## Scope

This bounded HDNS-B0013/HDNS-S005 slice makes Agent command-side
`dnsProbesFile` handling exact before guarded apply or configured probe
execution can interpret the path.

Direct or retained `config.Config` values such as `DNSProbesFile=" \t"` can no
longer be treated as absent while desired-state activation probes authorize a
real apply. Manual apply also reports a precise malformed-path failure instead
of a generic missing-probe configuration error. The command path now rejects
whitespace-only, padded, control-bearing, relative or non-canonical DNS probe
file paths, matching the exactness already enforced by `config.Load`.

This is source-test evidence only. It does not prove live production Agent mTLS
reconnect, certificate revocation distribution, CA rollover, signing-key
custody/rotation, production service-manager behavior, multi-replica
continuity, clean-target frontend qualification, independent UAT, release, or
GA.

## Source

- Source commit:
  `91de2431791ff0f0f77f6fb8ad6f4082d5d3ba90`
- Changed files:
  - `services/agent/cmd/hexdns-agent/main.go`
    SHA-256 `1528c612a979a5e92bdc36efc456f4cefc8d28e888f07cd69f847c8eb54becd0`
  - `services/agent/cmd/hexdns-agent/main_test.go`
    SHA-256 `e45f3eca2c1bc5a433586aee79af76046785b7c0d42e8abe35473cfdaed0ced9`

## Expected-Red

Before implementation, the Dockerized Agent command regressions failed because
malformed direct `dnsProbesFile` config was not rejected exactly:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/main_test.go &&
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'Test(PollOnceRejectsMalformedLocalProbeFileBeforeDesiredStateActivation|ManualApplyRejectsMalformedDNSProbeFileBeforeMutation)' -count=1 -v
```

Observed failures:

- `cmdPollOnceContext` returned success and promoted the staged config when
  `DNSProbesFile=" \t"` was present and desired-state activation probes passed.
- `cmdApply` returned `required DNS probe configuration is unavailable` instead
  of rejecting the malformed direct path exactly.

## Verification

After implementation, verification passed:

```text
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/agent/cmd/hexdns-agent/main.go services/agent/cmd/hexdns-agent/main_test.go
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run 'Test(PollOnceRejectsMalformedLocalProbeFileBeforeDesiredStateActivation|ManualApplyRejectsMalformedDNSProbeFileBeforeMutation)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent ./internal/config -run 'Test(PollOnce(DoesNotAcceptApplyWithoutRequiredDNSProbe|UsesDesiredStateActivationProbesWithoutLocalProbeFile|RejectsMalformedLocalProbeFileBeforeDesiredStateActivation|CanSucceedWithHealthGateExplicitlyDisabled)|Manual(ApplyDoesNotMutateWithoutRequiredDNSProbe|ApplyRejectsMalformedDNSProbeFileBeforeMutation|DryRunDoesNotRequireDNSProbeConfiguration|DryRunDoesNotRunServiceActions)|LoadRejectsMalformedDNSProbesFile|LoadAcceptsExactDNSProbesFile)' -count=1 -v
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
