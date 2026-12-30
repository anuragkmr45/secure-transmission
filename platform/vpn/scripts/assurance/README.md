# Assurance scripts

Production guards, gates, evidence collection, dossier assembly, signing, and
verification commands live here. Their contract tests remain in `../tests/`.

## First Checks

Run these from the repository root before treating a source tree as a release
candidate:

```powershell
node scripts\assurance\run-production-repository-preflight-guard.mjs
node scripts\assurance\run-production-readiness-blocker-gate.mjs
node scripts\assurance\run-server-postgres-integration-gate.mjs
```

`run-production-repository-preflight-guard.mjs` is the offline source-tree
preflight. It checks generated tracker views, production tracker accountability,
repository cleanliness, and Node package supply-chain guardrails.

`run-production-readiness-blocker-gate.mjs` is the release-acceptance hard stop.
It fails until the production tracker rows are accepted, the runtime secret
history-purge tracker is closed, and saved PostgreSQL integration/capacity
evidence is present.

The blocker gate requires all 13 distinct production row IDs, acceptance source
hashes, evidence, approver and a valid retest date. Expired acceptance exceptions
fail. Secret-remediation closure must explicitly be `CLOSED` and record
`closureEvidence.credentialRotationSha256`, `historyPurgeSha256`, `approver`
and a valid nonfuture UTC `approvedAt`, plus the completed purge. These are
accountability checks; authenticate the underlying reports and custody separately.

`run-server-postgres-integration-gate.mjs` is intentionally stricter than
`npm --prefix server run test:postgres`: it fails when `TEST_DATABASE_URL` is
missing and rejects all-skipped PostgreSQL runs.

For capacity evidence, run the PostgreSQL gate with capacity enabled:

```powershell
node scripts\assurance\run-server-postgres-integration-gate.mjs --include-capacity --target-sessions=300 --minimum-sessions=300 --output=<external-evidence-store>\server-postgres-integration-evidence.json
$env:SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH = '<external-evidence-store>\server-postgres-integration-evidence.json'
```

The `--output` path must be outside the source tree. The release blocker gate
reads the report from `SECURE_TRANSMISSION_POSTGRES_GATE_EVIDENCE_PATH`.
Filesystem aliases into the repository are rejected. Capacity evidence requires
at least 300 sessions; the current fixture supports at most 507. Invalid
capacity/output options are rejected before any database suite runs. Use a
disposable acceptance database because the suites apply migrations and create
fixtures.

The Docker-backed helper can start a disposable PostgreSQL instance for local
capacity proof, but production evidence must use an approved immutable image
digest or a commissioned database:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\assurance\run-control-plane-capacity-gate.ps1 -RunPostgresIntegration -TargetSessions 300 -MinimumSessions 300 -PostgresImage <approved-image@sha256>
```

## Blocker Handoff

The remaining production blockers and the exact inputs an operator must arrange
are listed in:

```text
Docs/STATUS.md#ref-operations-51-production-blocker-handoff-and-closure-plan
```

Do not pass secrets through chat, shell history, issue comments, or evidence
documents. Put them in the approved local secret store, HSM, commissioned
service, or environment variable required by the specific gate.
