---
title: Production HA validation smoke temp cleanup evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-S005]
---

# Production HA Validation Smoke Temp Cleanup Evidence

Date: 2026-07-28

Source commit: `cb62c847819a86a058144f82b3fa63fcba71478a`

## Summary

`scripts/dev/lab-production-ha-validation-smoke.sh` now writes its generated
invalid production-HA inventory and expected failure output to a private
`mktemp -d` directory and removes that directory through an exit trap. Interrupt
and termination signals also run the same cleanup and exit explicitly with
signal-specific status codes.

Before this slice, the smoke wrote the generated invalid inventory and result
JSON under `.hexdns-airgap-work/smoke` and left them behind even though they
were not retained evidence.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `scripts/dev/lab-production-ha-validation-smoke.sh` | `6b220db481ab99daa3c6c1c170c0d6d4bba65e014c80fa7ad50ef4d5f5cc4d94` |

## Verification

Passed before the source commit:

- `bash -n scripts/dev/lab-production-ha-validation-smoke.sh`
- `make lab-production-ha-validation-smoke`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`

The smoke still verifies the valid production two-site HA inventory and still
fails the generated invalid inventory for both `deployment.hidden_primary.required`
and `deployment.open_resolver.blocked`.

## Cleanup

The generated invalid inventory and expected failure output are temporary test
inputs, not release evidence, and are removed by the script itself. Post-run
audits found no `.hexdns-airgap-work/smoke`, `.hexdns-lab`, Python cache,
coverage, project-scoped lab/HexDNS Docker containers, volumes, or networks, and
no retained `hexdns-production-ha-validation.*` temp directories under
`${TMPDIR:-/tmp}` after the smoke exited.

## Remaining Limits

This is bounded smoke-script hygiene evidence only. It does not prove a live
production HA rollout, production failover, production VIP behavior, production
independent observer evidence, clean-target frontend qualification, independent
UAT, release, or GA readiness. `HDNS-S005` remains In Progress.
