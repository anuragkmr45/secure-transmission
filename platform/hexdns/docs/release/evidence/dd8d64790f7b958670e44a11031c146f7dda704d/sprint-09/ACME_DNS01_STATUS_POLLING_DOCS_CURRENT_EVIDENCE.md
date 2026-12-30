---
title: ACME DNS-01 status polling documentation evidence
status: current-worktree evidence
updated: 2026-07-25
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# ACME DNS-01 Status Polling Documentation

Current worktree aligns the public SecureCommKit adapter guidance and Manager
OpenAPI description with the ACME DNS-01 status retryability contract.

## Change

- `docs/integrations/SECURECOMMKIT_ACME_DNS01.md` now tells `Present()` flows
  that status polling can end at `observation_pending`, terminal success
  `observed`, or terminal failure.
- The same document now tells `CleanUp()` flows that status polling can end at
  delivered cleanup, terminal cleanup success `cleaned`, or terminal failure.
- `docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md` carries the same
  stable adapter contract wording.
- `services/manager-api/openapi/openapi.yaml` describes `retryable` as true
  only for non-terminal states that can still advance, and false for
  `observed`, `cleaned`, `failed`, `expired`, `ambiguous`, and unknown states.

## Verification

Executed in this worktree:

```bash
make docs-check
make contract-check-strict
git diff --check
```

## Remaining Gates

This is bounded documentation and OpenAPI contract truth evidence only. It is
not production PowerDNS/PostgreSQL/dnsdist/VIP proof, independent production
authoritative observation, SecureCommKit/HexShield certificate lifecycle
automation, UAT, release, production, or GA readiness.
