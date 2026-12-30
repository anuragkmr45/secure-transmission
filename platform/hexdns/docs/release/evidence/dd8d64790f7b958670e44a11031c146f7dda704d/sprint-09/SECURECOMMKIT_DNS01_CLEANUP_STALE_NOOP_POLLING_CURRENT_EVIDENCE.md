---
title: SecureCommKit DNS-01 cleanup-stale no-op polling evidence
status: current-worktree evidence
updated: 2026-07-27
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
---

# SecureCommKit DNS-01 Cleanup-Stale No-Op Polling

Source commit `4c2ce296dae7595d15ed9ea3aca26627351f7664` updates the
SecureCommKit DNS-01 integration guidance and adapter contract so downstream
clients treat `providerStatus="no_stale_intents"` as a terminal cleanup-stale
no-op result.

## Change

- `docs/integrations/SECURECOMMKIT_ACME_DNS01.md` now states that no stale
  automation-owned cleanup intents returns terminal `no_stale_intents` with
  `retryable=false`.
- `docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md` now carries the same
  no-op wording for adapter implementers.
- `scripts/quality/tests/test_validators.py` now fails if the cleanup docs stop
  documenting `providerStatus: "no_stale_intents"`, `retryable=false`, and the
  no-op result boundary.

## Reviewed Hashes

- `docs/integrations/SECURECOMMKIT_ACME_DNS01.md` SHA-256:
  `2f86c2123a49cf1da954fb0e18b1c5fefbc642b7d79cabb81e5576113677e3de`
- `docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md` SHA-256:
  `c3cddc97b95856acb95e68026a0fa4a2afe264f193a36dd1d0f1f512f38ac8b9`
- `scripts/quality/tests/test_validators.py` SHA-256:
  `8400cbc22526534ea3591207c4bcc0a2ee4d5ed941f66c8a86fe64c5a56f6659`

## Verification

Executed in this worktree:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py DocumentAndContractNegativeTests.test_securecommkit_dns01_cleanup_docs_separate_delivery_and_absence_proof -v
make fmt-check
make secret-scan
git diff --check
```

All commands above passed before the source commit. `make docs-check` was run
after the source commit and failed only because the reviewed material hash for
`scripts/quality/tests/test_validators.py` had not yet been refreshed.

## Cleanup

No repository cache/build directories were present for removal. No
`com.docker.compose.project=hexdns` containers or volumes were present, and no
project-named HexDNS/HexShield images were found before the source commit.

## Remaining Gates

This is bounded SecureCommKit integration documentation and validator evidence
only. It is not production DNS/VIP/independent observation, clean-target
HDNS-T0398, external acceptance, UAT, release, production, or GA readiness.
HDNS-B0018 remains In Progress.
