---
title: Agent image production security defaults evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# Agent Image Production Security Defaults

Current worktree aligns the packaged Agent image defaults with the production
runtime profile's mandatory security controls.

## Change

- `services/agent/Dockerfile` now sets the production image default
  environment for signed desired-state verification, desired-state expiry
  enforcement, and required zone-delivery fences in addition to mTLS.
- `scripts/quality/tests/test_onprem_agent_signing.py` now fails if the Agent
  Dockerfile drops the production runtime profile, mTLS defaults, signed
  desired-state default, expiry default, or zone-fence default.

## Verification

Executed in this worktree:

```bash
python3 scripts/quality/tests/test_onprem_agent_signing.py
make contract-check-strict
```

## Remaining Gates

This is bounded image/static-contract evidence only. It is not live production
mTLS reconnect evidence, certificate renewal or revocation proof, CA rollover,
production key custody, workload-certificate lifecycle, independent QA/UAT,
release, production, or GA readiness.
