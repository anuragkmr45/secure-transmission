# Agent Production Literal Credential Rejection Evidence

Date: 2026-07-26
Source commit: 4bfe0889dea1f7cb1065d8dbbabcd59c31b95e8b
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

Production Agent runtime configuration now rejects literal `nodeCredential` bearer custody from config files or `HEXDNS_AGENT_NODE_CREDENTIAL` environment overrides. Lab compatibility remains unchanged; production must use enrolled state, protected `nodeCredentialFile` custody, and the existing production mTLS/signing/expiry/fence controls.

## Evidence

- `services/agent/internal/config/config.go` now fails production-profile validation when `nodeCredential` is non-empty.
- `services/agent/internal/config/config_test.go` covers both JSON-config literal credential rejection and environment override rejection under a production runtime profile.
- The existing production-profile tests still accept the secure mTLS, signed desired-state, expiry-enforced, zone-fenced production profile without a literal bearer secret.

## Reviewed Hashes

- `services/agent/internal/config/config.go`: `923bf113ba5c41847af4d94ca4f7d79f40ddeb330e3bdf3dc612352bf1a17ba5`
- `services/agent/internal/config/config_test.go`: `345e32b9074af4722ed7d665fae4ba537e34388f7e3141e0d2aa33445a2bf982`

## Verification

- `make test-agent` passed.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `make docs-check` passed.
- `make tracker-check` passed, including the full validator suite with 189 tests.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `git diff --check` passed.

## Limits

This is bounded Agent production configuration fail-closed evidence only. It does not prove live production mTLS reconnect, revocation distribution, signing-key custody/rotation, CA rollover, workload-certificate lifecycle, multi-replica continuity, independent QA/UAT, release, or GA. `HDNS-B0013` remains In Progress.
