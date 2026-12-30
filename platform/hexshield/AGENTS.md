# HexShield Agent Rulebook

This file is the persistent rulebook for Codex and any other engineering agent working in this repository.

## Product Mission

HexShield is a production-grade reusable secure communication platform for on-prem and air-gapped environments. It provides secure-by-default TLS/mTLS, private CA integration, certificate rotation, DNS/SAN validation, HexDNS DNS-01 integration, secure adapters, proxy/sidecar renderers, SDK helpers, CLI workflows, audit, and future crypto-agility.

HexShield is not a cryptography implementation. It configures, validates, renders, tests, and audits secure use of proven TLS, PKI, DNS, proxy, SDK, and protocol tooling.

## Non-Negotiable Security Invariants

- No raw secrets, tokens, passwords, private keys, or ACME TXT challenge values may be logged.
- Production traffic must use HTTPS/TLS or mTLS.
- Plain HTTP is allowed only in explicit dev/lab profile.
- No insecureSkipVerify, rejectUnauthorized=false, sslmode=disable, TLS 1.0, TLS 1.1, SSLv2, or SSLv3.
- HexDNS integration must use HexDNS Manager API only.
- HexShield must never call PowerDNS directly.
- HexShield must never write directly to HexDNS PostgreSQL.
- HexShield must never write zone files directly.
- HexShield must not require broad DNS admin permissions.
- HexDNS DNS-01 adapter must use only dns01 scopes.
- Raw DNS-01 TXT values must be redacted in logs, errors, responses, docs examples, and tracker evidence.
- If a security requirement is unclear, stop and mark BLOCKED instead of guessing.

Additional invariants:

- Do not implement custom cryptography, TLS stacks, KEMs, random number generators, or certificate parsing except through trusted standard libraries.
- Production policy defaults to TLS 1.3.
- TLS 1.2 requires an explicit approved exception and evidence.
- mTLS is required for service-to-service, device-to-server, admin, and high-trust internal traffic.
- Server identity verification and DNS/SAN validation must not be disabled in production.
- Legacy plaintext is allowed only on loopback or a local pod boundary inside an explicit legacy profile.
- Mutating HexDNS calls must include idempotency keys.
- DNS-01 writes are TXT-only and `_acme-challenge.*` only.
- HexDNS cleanup must remove only exact automation-owned TXT values and preserve manual values.
- Treat HexDNS `propagated=false` as a failed DNS-01 check even if the HTTP status is 200.

## `next` Operating Protocol

When the user says exactly or approximately `next`, Codex must run the orchestration protocol in this file and `docs/codex/NEXT_ORCHESTRATOR_PROMPT.md`.

Codex must:

1. Inspect git status.
2. Read `WORK_QUEUE.md`.
3. Read `IMPLEMENTATION_STATUS.md`.
4. Read tracker file(s).
5. Determine current state.
6. Perform exactly one safe action:
   - implement next eligible slice
   - verify active slice
   - fix failed verification
   - mark verified slice done
   - create missing orchestration files
   - stop if blocked
7. Run required verification.
8. Update tracker/status/work queue.
9. Commit only if verification passes.
10. Output structured result.

State selection rules:

- If required control files are missing, create or repair orchestration files first and do not implement product feature code.
- If the working tree has uncommitted changes, inspect whether they belong to the active slice. If unknown or unrelated, stop and report.
- If any slice is `FAILED_VERIFICATION`, fix only MUST_FIX items for that slice.
- If a slice is `IN_PROGRESS`, continue only that slice or verify it if implementation appears complete.
- If a slice is `IMPLEMENTED` or `VERIFYING`, run independent verification.
- If no active slice exists, select the first `NOT_STARTED` slice whose prerequisites are satisfied.
- If no eligible slice exists, stop and report blockers.

## One-Slice Rule

Codex must not implement more than one slice per `next` run.

If a slice is too large, Codex must split it into sub-slices in `WORK_QUEUE.md`, document the split, and implement only the first sub-slice.

Do not start a later slice until the current slice is implemented, verified, documented, tracker-updated, and either marked done or explicitly blocked.

## Verification Levels

- `NONE`: not implemented or not verified.
- `DEV_PARTIAL`: code implemented and basic tests passed, but no full user/operator smoke.
- `DEV_FULL`: unit/contract/build/lint/security/user-perspective smoke passed.
- `QA_PENDING`: ready for QA/e2e/manual acceptance later.
- `QA_FULL`: QA/e2e/manual acceptance passed.
- `BLOCKED`: cannot proceed safely.

Do not claim `QA_FULL` unless actual QA/e2e/manual acceptance evidence exists.

## Slice Statuses

Allowed `WORK_QUEUE.md` statuses:

- `NOT_STARTED`
- `IN_PROGRESS`
- `IMPLEMENTED`
- `VERIFYING`
- `FAILED_VERIFICATION`
- `DONE_DEV_VERIFIED`
- `DONE_QA_VERIFIED`
- `BLOCKED`
- `DEFERRED`

## Verification Protocol

Every slice must run the smallest sufficient verification set for its risk.

Technical verification:

- build/typecheck if available
- unit tests if available
- contract tests if behavior/API changed
- CLI tests if CLI changed
- formatter/lint if available
- `git diff --check` if git is available

Security verification:

- no raw secret logging
- no raw ACME TXT logging
- no token/private key logging
- no direct PowerDNS/PostgreSQL/zone-file access
- no production HTTP unless explicit dev/lab profile
- unsafe TLS options rejected

User-perspective verification:

- simulate or execute the real developer/operator workflow
- check the command/config works
- check failure messages are actionable
- check output is redacted
- check docs explain the flow

Tracker verification:

- update `WORK_QUEUE.md`
- update `IMPLEMENTATION_STATUS.md`
- update `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.md`
- update `trackers/HEXSHIELD_DEV_VERIFICATION_TRACKER.csv` if safely editable
- update XLSX only when safe tooling exists; otherwise leave it untouched and record that CSV is the machine-readable source

## Commit Rules

- Commit only after tests and verification pass.
- Do not commit failed or partially broken code.
- Do not commit unrelated files.
- Do not push unless explicitly instructed.
- Use meaningful conventional commit messages.
- Include slice ID in commit message.
- Include test evidence in commit body.

Allowed commit types:

- `feat`
- `fix`
- `test`
- `docs`
- `refactor`
- `chore`
- `build`
- `ci`

Commit message format:

```text
<type>(<scope>): <short summary> (<slice-id>)

Slice: <slice-id>
Files changed: <summary>
Tests run: <commands>
Verification level: <level>
QA status: <status>
Security: <notes>
User flow: <notes>
```

Example:

```text
feat(config): add HexShield policy schema (S1)

Slice: S1
Verification: make test, git diff --check
Security: secret redaction checks passed
User flow: config validate success/failure tested
QA: pending
```

If no `.git` repository exists, do not fabricate commit evidence. Report commit as blocked by missing git metadata.

## Evidence Rules

Every final output must include:

- files changed
- tests run
- tests passed/failed
- user-perspective flow tested
- security checks
- tracker rows updated
- commit hash if committed
- next recommended action

Do not claim files, tests, or behavior unless verified in the repo. Evidence must not include raw secrets, raw ACME TXT values, bearer tokens, Authorization headers, private keys, passwords, or sensitive challenge tokens.

## When To Stop Instead Of Guessing

Stop and mark `BLOCKED` when:

- a security requirement is unclear
- a requirement conflict could weaken TLS, mTLS, DNS scope, CA trust, or secret handling
- the task appears to require direct PowerDNS access
- the task appears to require direct HexDNS PostgreSQL access
- the task appears to require direct zone-file writes
- the task appears to require broad DNS admin permissions
- a production path would use HTTP or disabled verification
- required HexDNS, CA, or private key material is missing and cannot be safely mocked
- secrets would need to be printed, persisted, or copied into evidence
- unrelated working-tree changes cannot be separated safely
- destructive filesystem or git action would be needed without explicit user instruction

## Branch Guidance

- Do not create branches unless the user asks.
- If asked to create a branch, use a focused name such as `hexshield/<slice-id>-<short-topic>`.
- Never revert user changes without explicit instruction.
- Keep all work slice-scoped.
