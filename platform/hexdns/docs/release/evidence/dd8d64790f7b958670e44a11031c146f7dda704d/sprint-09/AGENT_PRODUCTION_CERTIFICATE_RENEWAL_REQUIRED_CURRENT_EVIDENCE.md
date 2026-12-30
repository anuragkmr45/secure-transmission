# Agent Production Certificate and Key Rotation Required Evidence

Date: 2026-07-26
Source commit: 98e24dd1d6d181c982944c7ac02331339ab6bab4
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

The Agent production runtime profile now requires both certificate renewal and certificate key rotation to be enabled. Raw Agent defaults remain lab-compatible, but the packaged production image and on-prem VM3 production profile set `HEXDNS_AGENT_CERTIFICATE_RENEWAL_ENABLED=true` and `HEXDNS_AGENT_CERTIFICATE_KEY_ROTATION_ENABLED=true`.

## Evidence

- `services/agent/internal/config/config.go` rejects `runtimeProfile=production` when `certificateRenewalEnabled=false`.
- `services/agent/internal/config/config.go` rejects `runtimeProfile=production` when `certificateKeyRotationEnabled=false`.
- `services/agent/internal/config/config_test.go` covers disabled-renewal and disabled-key-rotation rejection and verifies valid production profiles retain renewal and key rotation together with mTLS, signed desired-state verification, expiry enforcement, and zone-delivery fences.
- `services/agent/Dockerfile`, `deploy/onprem/docker-compose.vm3-dns-data-plane.yml`, and `deploy/onprem/.env.example` now default production Agent certificate renewal and key rotation to enabled.
- `scripts/quality/tests/test_validators.py` fails closed if the on-prem VM3 profile or `.env.example` drifts away from mandatory certificate renewal and key rotation.
- Current docs in `deploy/onprem/README.md`, `docs/operations/CERTIFICATE_LIFECYCLE.md`, `docs/operations/DOCKER_FIRST_DEVELOPMENT.md`, and `docs/release/KNOWN_LIMITATIONS.md` describe certificate renewal and key rotation as mandatory for production while preserving live production reconnect, external custody, and CA rollover as separate gates.

## Reviewed Hashes

- `services/agent/internal/config/config.go`: `6080e92ba1206ba618bf6b87b7782f63a0fa089d25207283fde7765f55d770d9`
- `services/agent/internal/config/config_test.go`: `3ab7d8b623151ac179bdfd1f6db150e24d8514c9cedcdd7ac253e5a400bfc1a5`
- `services/agent/Dockerfile`: `558a2493c6c3140d974b65df33711515552d31a45c3091b16b1bc26c43000253`
- `deploy/onprem/docker-compose.vm3-dns-data-plane.yml`: `ec5a64282bdfbcf1f6d82a57423ff404372e2a447fca7a268888a71d283053d9`
- `deploy/onprem/.env.example`: `9bc4937379b4219e16f38efb20dfb257a8db8e5e32d4b2231e23d6c75ef09f86`
- `deploy/onprem/README.md`: `a9302e01fbc31c2f827791bda66721d42e8dfb39aab1becc9d4f62b13a8784a2`
- `scripts/quality/tests/test_onprem_agent_signing.py`: `5b4222cea5d05bab8e1baa5e59271014180fdff53f8486c7683af8dff62a0de7`
- `scripts/quality/tests/test_validators.py`: `96c8f469e9e18d02ada82dceae97649ecd986088c52f02cb8c746bcae3d05839`
- `docs/operations/CERTIFICATE_LIFECYCLE.md`: `4b31b14510a46dc39eb14906164cb5d0a53f0a7356397152145ed3107252b62b`
- `docs/operations/DOCKER_FIRST_DEVELOPMENT.md`: `4f2c54483d505a2b716e9d05954678545c44e8c53cc9098f2c615fb95015da01`
- `docs/release/KNOWN_LIMITATIONS.md`: `965be988cc941aeee9ff5af0029d5ec30bff929f473f29896127c588d463f9ae`

## Verification

- `make test-agent` passed.
- `python3 scripts/quality/tests/test_onprem_agent_signing.py` passed.
- `python3 scripts/quality/check_compose.py` passed.
- `make contract-check-strict` passed.
- `make docs-check` passed.
- `make tracker-check` passed with the full validator suite, 189/189 tests.
- `make fmt-check` passed.
- `make secret-scan` passed.
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only` passed.
- `git diff --check` passed.

## Limits

This is bounded Agent production startup-policy, packaging and static-template evidence only. It does not prove live production mTLS reconnect, CA rollover, revocation distribution, signing-key custody/rotation, workload-certificate lifecycle, multi-replica continuity, independent QA/UAT, release, or GA. `HDNS-B0013` remains In Progress.
