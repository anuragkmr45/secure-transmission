# Agent On-Prem Certificate Renewal Control Contract Evidence

Date: 2026-07-26

Scope: bounded on-prem Agent node-identity certificate renewal and key-rotation deployment contract.

Material commit:

- `86e9d9bbd67c1edaa2dc9ba4bff321c54a9490a7`

## Change

- VM3 on-prem Agent Compose and `.env.example` keep `HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED=false` and `HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED=false` as explicit defaults.
- VM3 on-prem operator text now states that production certificate renewal must keep HTTPS `authMode=mtls` with `requireMTLS=true`.
- `scripts/quality/tests/test_onprem_agent_signing.py` now fails closed if the VM3 production Agent profile stops advertising mTLS, required mTLS, opt-in renewal/key-rotation controls, or the renewal/mTLS operator boundary.
- `scripts/quality/tests/test_validators.py` now keeps the same renewal/mTLS boundary covered in the full tracker validator suite.

## Reviewed Hashes

- `deploy/onprem/.env.example`: `f00d33546e29ffe35a50e43969fcd14213de24dfa257483eceafbcb157b90d64`
- `deploy/onprem/README.md`: `2f939b10e5f0cce9bf222863aae43590c9bf26426eedd8aabac20da1ba0c26ad`
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml`: `401e027fcdf71f87167d12a779bb17472b1bc41c2945afbc6243be7d3234aec4`
- `scripts/quality/tests/test_onprem_agent_signing.py`: `df991ec54d6f315931bb23cb23c056afec7c045c5cf8d24f5b4a7e50710285a6`
- `scripts/quality/tests/test_validators.py`: `eb420c83881d668f8d14b7d1e7746dfc54c689ccb40915b9013b3d078f5839a0`

## Verification

- `python3 scripts/quality/tests/test_onprem_agent_signing.py` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py OnPremDataPlaneHardeningTests.test_onprem_agent_certificate_rotation_controls_are_explicit_and_opt_in -v` passed.
- `make tracker-check` passed, including `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/tests/test_validators.py` with 172 tests.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make secret-scan` passed.
- `git diff --check` passed.
- `python3 scripts/quality/update_active_execution_index.py --validate-only` passed.

## Truth Classification

`IMPLEMENTED_NOT_RUNTIME_VERIFIED`

This evidence proves bounded static on-prem deployment contract hardening for Agent node-identity renewal controls. It does not prove live production mTLS reconnect, CA rollover, revocation distribution, production PKI custody, workload/application certificate lifecycle, independent UAT, release, or GA.
