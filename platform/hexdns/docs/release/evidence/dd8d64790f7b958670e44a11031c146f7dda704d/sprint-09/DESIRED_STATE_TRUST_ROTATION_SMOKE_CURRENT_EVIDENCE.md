---
title: Desired-state trust rotation smoke evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0013, HDNS-S005]
---

# Desired-State Trust Rotation Smoke Evidence

Source commit: `a5ffc296e943b953bb9cc74d7af82f81f2903428`

## Summary

The source now exposes a focused release smoke for desired-state signing trust
rotation overlap:

```text
make desired-state-trust-rotation-smoke
```

The smoke runs the Manager signing overlap regressions in Docker, runs the
Agent trust-anchor overlap and fail-closed custody regressions in Docker, and
then runs the on-prem signed desired-state contract checker.

The production Agent image and VM3 production profile now agree that
node-identity certificate renewal and certificate key rotation are mandatory by
default. The on-prem checker fails closed if VM3, `.env.example`, the Agent
Dockerfile, or the README drift back to an unsigned, non-expiring, insecure
HTTP, non-mTLS, non-renewing, or non-key-rotating production posture.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `Makefile` | `b9b4edbf995ff8406af36b614a97cb170171d16aa5c264d51468eb99c0838da2` |
| `deploy/onprem/README.md` | `6d06efa0d83d1c3c78ab7c4014c8b5649092f102376da4ce1df0e33b7aabf45a` |
| `deploy/onprem/docker-compose.vm3-dns-data-plane.yml` | `dcf34f1d99928f6d28b2baa9f979891939354599c91e94b646d6a2af5134d47d` |
| `scripts/dev/desired-state-trust-rotation-smoke.sh` | `47bab487819b18629fe7fc85ea5421b4ce942cd6bb22ebdeadf4ea1616e940f4` |
| `scripts/quality/tests/test_onprem_agent_signing.py` | `d7c8eced611985d42aed56d0d50ae14f63650882adce4161b279c75e4a01c92a` |
| `services/agent/Dockerfile` | `adfb6f822dbdf9123e03355468c8e009b6a66c3a7b579d3078e8eef5d367f43e` |

## Verification

Passed before the source commit:

- `bash -n scripts/dev/desired-state-trust-rotation-smoke.sh`
- `make desired-state-trust-rotation-smoke`
- `make fmt-check`
- `make contract-check-strict`
- `make test-agent`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_onprem_agent_signing.py`
- `git diff --check`

The first `make signing-key-rotation-smoke` attempt in this slice exposed stale
static on-prem expectations: the checker still expected
`HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED=false` and older README wording.
The checker was corrected to require key rotation enabled by default and the
smoke target was renamed so the script is tracked instead of being ignored by
the repository's secret-material `*signing-key*` pattern.

## Cleanup

Pre-commit cleanup removed stale `.hexdns-artifact-escape-canary-*` generated
directories. Project-scoped Docker audits found no `lab_` or `hexdns` matching
containers, volumes, or images remaining after the smoke.

## Remaining Gates

This is bounded local Dockerized source/test evidence for Manager public-key
overlap selection, Agent trust-bundle verification, unsafe trust-anchor
rejection, and on-prem production default alignment. It does not prove accepted
external signing-key custody, a production rotation ceremony, revocation
distribution, live production mTLS reconnect, CA rollover, workload-certificate
lifecycle, multi-replica continuity, independent QA/UAT, release, production,
or GA readiness. `HDNS-B0013` and `HDNS-S005` remain In Progress.
