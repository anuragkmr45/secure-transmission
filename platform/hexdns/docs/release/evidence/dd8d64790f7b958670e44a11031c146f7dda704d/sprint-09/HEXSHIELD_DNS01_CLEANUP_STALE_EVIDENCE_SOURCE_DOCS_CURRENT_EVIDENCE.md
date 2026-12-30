---
title: HexShield DNS-01 cleanup-stale evidence source docs
status: current-worktree evidence
updated: 2026-07-28
truth_classification: DOCUMENTED_ONLY
---

# HexShield DNS-01 Cleanup-Stale Evidence Source Docs

Source commit `04150cc09a6e198d570677a4e40551038cba29cb` updates the
HexShield package README and SecureCommKit DNS-01 guidance so cleanup-stale
evidence sources are visible in human-facing docs as well as in the contract
schemas and fixtures.

## Change

- `contracts/hexdns-hexshield/v1/README.md` now states that cleanup-stale
  results require non-secret `evidence`.
- Stale cleanup-intent responses are documented with
  `source=manager-durable-cleanup-intent` and provider absence proof still
  pending.
- Terminal no-op responses are documented with `source=manager-store`, proving
  retained Manager no-op state only.
- `docs/integrations/SECURECOMMKIT_ACME_DNS01.md` and
  `docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md` now preserve the same
  source vocabulary and warn clients/adapters not to treat these responses as
  provider cleanup or authoritative DNS absence proof.
- The focused validator now requires both SecureCommKit DNS-01 documents to
  preserve the two cleanup-stale evidence source names.
- The HexShield integration-candidate manifest is repinned to
  `04150cc09a6e198d570677a4e40551038cba29cb`.

## Reviewed Hashes

| Artifact | SHA-256 |
| --- | --- |
| `contracts/hexdns-hexshield/v1/README.md` | `88ca9e917c99bd0dd579a9e3a8e923186d8dcbc679fee260e0870c59d425494f` |
| `docs/integrations/SECURECOMMKIT_ACME_DNS01.md` | `d3c0724e5639479b146e1d79bdb391a139ca7fa06b294b07fb4eca82a82a546c` |
| `docs/integrations/SECURECOMMKIT_ADAPTER_CONTRACT.md` | `dc13929bc8be119163ef16ab111b81bbda2079900bd83b35973ec4d36ec7337c` |
| `scripts/quality/check_hexshield_contract_candidate.py` | `96bb3b272d814450d9d2dde5972e38e87a816ec118e90b9a9be02676140a7a23` |
| `scripts/quality/tests/test_validators.py` | `a180f9fef8f0aaa561f1468df0150329100782f654a38c936bf89fe3ef02c6a8` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `4cd486a3411ed6815d8d4bc78d93bfdd4d1aa20f534eeb31767be0335ee34157` |

## Verification

Executed in this worktree:

```bash
python3 -m unittest scripts.quality.tests.test_validators.DocumentAndContractNegativeTests.test_securecommkit_dns01_cleanup_docs_separate_delivery_and_absence_proof -v
python3 scripts/quality/check_hexshield_contract_candidate.py
make fmt-check
make secret-scan
git diff --check
```

The HexShield integration-candidate checker failed before manifest repin only
because `hexdns_commit_sha` was stale for
`contracts/hexdns-hexshield/v1/README.md`. It passed after the manifest and
reviewed checker hash constants were refreshed.

## Cleanup

The focused `unittest` run created `scripts/quality/tests/__pycache__`; it was
removed before the source commit. No project-scoped HexDNS/lab Docker
containers, volumes, or images were present during the cleanup audit.

## Remaining Gates

This is bounded documentation and static-validator evidence. It does not prove
provider cleanup, production DNS/VIP behavior, independent production
authoritative observation, clean-target HDNS-T0398 frontend qualification,
external HexShield acceptance, UAT, release, production, or GA readiness.
HDNS-S005 and HDNS-B0018 remain In Progress.
