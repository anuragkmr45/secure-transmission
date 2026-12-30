# Agent Production Expected Environment Evidence

Date: 2026-07-26
Source commit: ecae6817d1672c0a3dacdf21cc8af89f0aa5f3b5
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The Agent production runtime profile now fails closed unless the expected
signed desired-state envelope environment is explicitly `production`. This
prevents a production-profile Agent from retaining the lab-compatible default
`expectedEnvironment=lab` or accepting a staging envelope boundary.

## Evidence

- `services/agent/internal/config/config.go` rejects
  `runtimeProfile=production` unless `expectedEnvironment=production`.
- `services/agent/internal/config/config_test.go` covers omitted/default
  production environment rejection, staging environment rejection, accepted
  production environment, and environment-driven production startup.
- `deploy/onprem/.env.example` and
  `deploy/onprem/docker-compose.vm3-dns-data-plane.yml` now set
  `HEXDNS_AGENT_EXPECTED_ENVIRONMENT=production` for the VM3 production Agent.
- `deploy/onprem/README.md` documents the startup requirement next to the
  existing mTLS, signing, expiry and certificate-renewal requirements.

## Reviewed Hashes

- `services/agent/internal/config/config.go`: `6080e92ba1206ba618bf6b87b7782f63a0fa089d25207283fde7765f55d770d9`
- `services/agent/internal/config/config_test.go`: `3ab7d8b623151ac179bdfd1f6db150e24d8514c9cedcdd7ac253e5a400bfc1a5`
- `deploy/onprem/.env.example`: `9bc4937379b4219e16f38efb20dfb257a8db8e5e32d4b2231e23d6c75ef09f86`
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml`: `ec5a64282bdfbcf1f6d82a57423ff404372e2a447fca7a268888a71d283053d9`
- `deploy/onprem/README.md`: `399fef6df07fa4a600c51a6a475541566a5c413605aaaf59aba6a0e3d68ae7b2`

## Verification

- Dockerized focused `go test ./internal/config -run 'TestLoadProductionRuntimeProfile|TestLoadReadsProductionRuntimeProfileFromEnvironment|TestLoadRejectsWhitespaceMutatedMode' -count=1 -v` passed.
- `make test-agent` passed.
- `make fmt-check` passed.
- `make contract-check-strict` passed, including 11/11 compose renders.
- `make docs-check` passed.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `make tracker-check` passed with tracker validation, traceability validation, and 189/189 validator tests.
- `git diff --check` passed.

## Limits

This is bounded Agent startup-policy, test and on-prem template evidence. It
does not prove live production mTLS reconnect, revocation distribution,
signing-key custody or rotation ceremony, CA rollover, workload-certificate
lifecycle, multi-replica continuity, independent QA/UAT, clean-target
`HDNS-T0398`, release, production acceptance, or GA. `HDNS-B0013` remains In
Progress.
