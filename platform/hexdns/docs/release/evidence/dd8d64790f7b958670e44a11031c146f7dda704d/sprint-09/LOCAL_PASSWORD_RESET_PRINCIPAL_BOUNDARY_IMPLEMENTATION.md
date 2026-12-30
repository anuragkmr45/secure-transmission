# Local password-reset principal boundary implementation

## Accepted bounded outcome

`HDNS-B0038` closes the machine-principal path for local user password reset. The
Manager route now requires a human principal after authentication and
`security:write` authorization and before the password-reset handler can read
the target, decode the body, hash a password, or write the control-plane store.
An API token receives a generic non-cacheable `403`, the target password remains
unchanged, the original login remains usable, and the denial audit contains no
password or token material.

This slice does not change password policy, session invalidation, identity-provider
or break-glass routes, BFF custody, Agent behavior, certificate lifecycle,
desired state, provider writes, database schema, or DNS serving state.

## Implementation evidence

- Commit `587be20` composes `requireHumanPrincipal` after `requirePermission` on
  `POST /api/v1/security/users/{id}/reset-password` in
  `services/manager-api/internal/api/server.go`.
- `services/manager-api/internal/api/password_reset_principal_test.go` proves
  API-token denial, unchanged target hash, redacted audit, original-login
  continuity, and deliberate human reset behavior.
- `scripts/dev/lab-password-reset-principal-qa.sh` and
  `scripts/dev/password-reset-principal-client.mjs` provide the isolated
  Dockerized fresh-PostgreSQL lifecycle: machine denial, original-login
  continuity, deliberate fresh-human reset, replacement-login behavior,
  persisted audit counts, log scanning, and exact cleanup.
- The existing `services/manager-api/internal/api/server.go` authentication
  and RBAC wrappers remain authoritative; no frontend permission check is used
  as a security boundary.

## Validation recorded

- `make test` — pass (Dockerized Manager and Agent unit suites).
- `make test-security` — pass (security, redaction, audit-integrity,
  compliance, identity and secret-scan suites).
- `make docs-check` — pass after the reviewed source hashes were synchronized.
- `make contract-check` and the dedicated focused test were reviewed for this
  route; no OpenAPI shape changed.
- `make lab-password-reset-principal-qa` — pass at current source `04ec2f8`,
  source fingerprint `68e9de1493ba2dd71fbeda994d2e653489ac119e7e9994e9c022fc58e8c152a5`,
  all 41 migrations, machine reset `403`, original login after denial `200`,
  machine replacement login `401`, human reset `200`, original login after
  human reset `401`, replacement login `200`, persisted state `1|1|1|1`, and
  exact project cleanup. The isolated run used the locally approved ARM64
  Manager image `sha256:f31a678ea20ecb3d32db350f6234989df7b4bbb41cc1e38404a593429b9f8eff`,
  PostgreSQL image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`,
  and quality image `sha256:1be378d216298dd05bdb6129d9560d53590d1f5e641364c65d3eeaab6ec82fc6`.
  Retained evidence is
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-04ec2f8a-1784380987-98678.json`
  with SHA-256
  `41e5e26d2c842e868dd42551e13890eb6ee8be68be30a2a3c5cec2dd894da486`.

The current-source frontend-quality aggregate now passes at
`t0395-b3a92331-6052` with 144/144 contracts and exact cleanup. This is still
same-daemon ARM64 evidence; independent role UAT and clean-target
`HDNS-T0398` evidence are not claimed here. The product and release remain
**NO-GO / UNVERIFIED** until those gates and the broader high-risk
principal-policy work are accepted.

## Current source refresh — password-change session invalidation

- Commit `86693d4` makes a successful local password change revoke every
  unrevoked Manager session for that user with the reason
  `password_changed`. SeedStore and PostgreSQL perform the invalidation in the
  same password-update transaction; no migration was required because
  `auth_sessions.revoked_reason` already exists in migration 002.
- `services/manager-api/internal/api/security_test.go` proves that both the
  current and parallel pre-existing bearer sessions receive `401` after the
  password change and that both stored sessions carry the revocation reason.
  `services/manager-api/internal/store/session_postgres_integration_test.go`
  covers the equivalent fresh-PostgreSQL transaction.
- The current source `make lab-password-reset-principal-qa` run
  `b0038-86693d45-1784395881-40393` applied all 41 migrations and passed
  `resetSessionRevokedStatus=401` and
  `parallelResetSessionRevokedStatus=401`, alongside the existing machine
  denial, human reset, audit, persistence, redaction and cleanup checks.
  Retained evidence is
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-86693d45-1784395881-40393.json`
  with SHA-256
  `de5dae7f83db951d92454004564be8bff367cc5ec27f875af71f63579ae60e72`.
- The authorized current-source Docker frontend aggregate
  `t0395-86693d45-39878` passed BFF/OIDC 102/102, PostgreSQL custody 16/16,
  browser/API/mock contracts 144/144 with zero skipped/flaky/unexpected
  results, build/lint/scans and exact cleanup. Retained evidence is
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-86693d45-39878.json`
  with SHA-256
  `0d5fe34d35cb14467b284a80f85b5f810a548bf02da0ab2e2bf919180911b466`.

This closes the bounded existing-session invalidation behavior for B0038. It
does not claim independent role UAT, broader recovery acceptance, workload
certificate lifecycle, or clean-target `HDNS-T0398` qualification.

## Current-source principal-boundary refresh

- The current branch reran `make lab-password-reset-principal-qa` at source
  `90a66844ed7e6dbae3271eef03bdca803988f0ed` (full SHA), using the pinned
  linux/arm64 Manager image `sha256:c2c2b3a391bfe5521d8070eef29e6023620226c8a00a7236dbaadd2c7f147ec3`,
  PostgreSQL image `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`,
  and quality image `sha256:b50026a33dc58da54aeeeb018845edd8fbe10ff0121f2d94d2c6d82b920d35cd`.
- Fresh PostgreSQL applied all 41 migrations and passed machine denial `403`,
  original-login continuity `200`, attempted replacement-login denial `401`,
  deliberate human reset `200`, old-password denial `401`, replacement login
  `200`, machine inventory `200`, redacted output checks, and exact cleanup.
  Persisted state was `1|1|1|1`; no sensitive output was exposed.
- Retained evidence is
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-90a66844-1784407150-47442.json`
  with SHA-256
  `072c68cabc8b98c945bfa74d6f4dd6f666b2565a96345a9609f4746a6f25ad60`.
- This is current-source same-daemon ARM64 evidence. It does not claim
  independent security-administrator UAT, clean-target `HDNS-T0398`, or
  production/release/GA acceptance.

## Current-source boundary-order regression — `d1f6ae3`

- Commit `d1f6ae3` extends
  `services/manager-api/internal/api/password_reset_principal_test.go` with
  expected-red malformed-body and unknown-target cases for an authorized API
  token. Both requests return the same generic `403` and one redacted
  `authz.human_principal_required` audit event, proving the principal guard
  runs before JSON decoding and target lookup rather than merely rejecting a
  valid reset payload.
- Dockerized `make test-manager` passed every Manager package, including the
  new boundary-order cases. `make test-security` passed log-redaction,
  security-hardening, audit-integrity, compliance, identity and secret-scan
  smokes. `make fmt-check` and `git diff --check` also passed.
- This is a focused regression strengthening the existing B0038 boundary; it
  does not claim independent role UAT, production password-recovery ceremony,
  clean-target `HDNS-T0398`, or release/GA acceptance.

## Recovery boundary

If the change is interrupted, use the documented human recovery path and verify
the target login before attempting another reset. Do not remove the human guard,
restore machine password administration, expose raw credentials, or invalidate
unrelated sessions to make a test pass.

## Current-source QA refresh — `684b8a0`

- `make lab-password-reset-principal-qa` passed in isolated project
  `b0038-684b8a07-1784411460-79434` using fresh PostgreSQL and all 41
  migrations.
- The sanitized result proved machine reset `403`, original login after denial
  `200`, machine replacement login `401`, human reset `200`, original login
  after human reset `401`, replacement login `200`, both pre-existing session
  revocations `401`, machine inventory `200`, no sensitive output, and exact
  cleanup. Persisted state was `1|1|1|1`.
- Manager image:
  `sha256:c2c2b3a391bfe5521d8070eef29e6023620226c8a00a7236dbaadd2c7f147ec3`;
  PostgreSQL image:
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`;
  quality image:
  `sha256:b50026a33dc58da54aeeeb018845edd8fbe10ff0121f2d94d2c6d82b920d35cd`.
- Retained evidence:
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-684b8a07-1784411460-79434.json`
  (SHA-256
  `204eba919a6e3b083a026cd534482a1e47b6c2bb24d8bb79b6fd06f8e9feecce`).

This remains same-daemon ARM64 evidence. Independent role UAT, clean-target
`HDNS-T0398`, production/release/GA acceptance, and broader identity lifecycle
qualification remain open.

## Current-head principal-boundary QA refresh — `63b569b`

- `make lab-password-reset-principal-qa` ran at source
  `63b569bf7721910d7b7ab57247e21db0aba9263c` in isolated project
  `hexdns_b0038_63b569bf_1784462530_86197` using fresh PostgreSQL and all 41
  migrations.
- The sanitized result passed machine reset denial `403`, original-login
  continuity `200`, attempted machine replacement-login denial `401`, deliberate
  human reset `200`, old-password denial `401`, replacement login `200`, machine
  inventory `200`, both existing-session revocations `401`, redacted audit and
  sensitive-output checks, with persisted state `1|1|1|1` and exact cleanup.
- Retained evidence is
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-63b569bf-1784462530-86197.json`
  with SHA-256
  `0395e6686a83ddc8a7b553cdf3851b7b0395db4b6c066302a8037a8a9ce9f201`.
  Source fingerprint is
  `f85de339d5343bbd8e8192f8aace1e9f887b0e920f5c440c6f26776955456ec7`; the
  Manager, PostgreSQL, and quality fixture images are the approved current
  digests recorded by the QA result.

This refresh strengthens current-source QA only. Independent security-
administrator UAT, production recovery ceremony, clean-target `HDNS-T0398`,
and release/GA acceptance remain open.

## Current-head principal-boundary QA refresh — `d66982b`

- `make lab-password-reset-principal-qa` passed at current source
  `d66982bf8ffd692c489a30c5cfe5cf2d9ecdc3a0` in isolated project
  `hexdns_b0038_d66982bf_1784510917_67419`, using fresh PostgreSQL and all 41
  migrations.
- The sanitized result proved machine reset `403`, original login after
  denial `200`, attempted machine replacement login `401`, deliberate human
  reset `200`, old-password denial `401`, replacement login `200`, both
  existing-session revocations `401`, machine inventory `200`, one redacted
  denial audit, one successful reset audit, no sensitive output, and exact
  cleanup. Persisted state was `1|1|1|1`.
- Manager image:
  `sha256:9917bd1688f56f97a5d604e6711c1bfcd8b93710af76c50470215ecdeee802b5`;
  PostgreSQL image:
  `sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777`;
  quality image:
  `sha256:3b7da7a828eca4aaf5730a41a3d1bc7a22467ede0c7e379ff35fb046fe7e970d`.
- Retained evidence:
  `.hexdns-airgap-work/password-reset-principal-qa-evidence/b0038-d66982bf-1784510917-67419.json`
  (SHA-256
  `7822f36e43438e5a8c1671bb97c97ebe9c38ceedc10ab14330fa3b6393a51303`).

This remains same-daemon ARM64 evidence. Independent security-administrator
UAT, production recovery ceremony, clean-target `HDNS-T0398`, and
release/GA acceptance remain open.
