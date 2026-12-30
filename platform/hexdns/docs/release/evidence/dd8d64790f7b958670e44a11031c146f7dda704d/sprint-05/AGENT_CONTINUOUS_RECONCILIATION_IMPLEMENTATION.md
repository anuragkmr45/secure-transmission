# B0012 Agent Continuous Reconciliation Implementation Candidate

## Scope and evidence boundary

This record describes the current-worktree candidate for `HDNS-B0012` against immutable source baseline `dd8d64790f7b958670e44a11031c146f7dda704d`. It is source and Dockerized Go-test evidence, not independent QA, a production container qualification, effective DNS-daemon activation proof, release acceptance, or GA evidence.

## Expected-red

Before production implementation, focused tests were added for immediate polling, bounded exponential retry, deterministic jitter, cancellation, invalid polling configuration, restart decisions, atomic state replacement, and symlink-safe persistence. The pinned local `golang:1.22-alpine` run failed to compile because `Loop`, `JitterDuration`, `DiskState`, `DecideAttempt`, polling configuration fields, and persisted attempt fields did not exist. That failure reproduced the baseline defect without changing Manager, database, provider, certificate, or DNS serving state.

## Implemented candidate

- The no-command daemon and explicit `run` command start local health/preflight/metrics HTTP service and a supervised reconciliation loop together.
- The loop polls immediately, applies bounded configurable jitter, exponentially backs off from Manager/reconciliation errors, resets to the normal interval after success, and stops through context cancellation on `SIGINT` or `SIGTERM`.
- Polling configuration defaults to a 30-second interval, 20-percent jitter, two-second retry minimum and 60-second retry maximum. Invalid zero, nonnumeric, out-of-range, or inverted values fail configuration loading.
- Agent state is written through a `0600` temporary file, file `fsync`, atomic rename, and parent-directory `fsync`; replacement does not follow an existing `state.json` symlink.
- Before a mutating activation, state records the pending config version and `applying` phase. A restart recovers without reapplying only when both the active manifest and LKG marker match that pending version. Missing, mismatched, or partially promoted disk state blocks further activation for manual recovery rather than guessing.
- Completed, failed, and dry-run versions are recorded. A repeated desired version is a no-op or explicit processed-version skip; retry requires a new immutable version. Dry-run never invokes service reload/status actions and leaves no pending activation marker.
- Reconciliation work uses the loop context for Manager calls, service validation/actions, probes, service-health reporting, and heartbeat reporting. HTTP listener creation is synchronous and shutdown is bounded.
- Long-running logs classify reconciliation failure without emitting the raw Manager URL or transport error. One-shot Manager-unavailable JSON uses fixed copy rather than reflecting network text.

## Tests executed

- Expected-red focused command: nonzero compile failure on the absent reconciliation, state, and config APIs.
- Focused current command: `go test ./internal/reconcile ./internal/state ./internal/config -count=1` passed in pinned Go 1.22.
- Full current command: `go test ./... -count=1` passed every Agent package.
- Current `go vet ./...` passed.
- Integration coverage proves completed-version duplicate suppression, post-LKG restart recovery without reapply, dry-run duplicate suppression/no pending marker, explicit disabled-health-gate success, and prompt cancellation.
- Repository-wide `make test`, `make build-agent`, `make fmt-check`, and `make lint` passed. The first non-escalated build and format attempts stopped at Docker-socket authorization before compilation; authorized serial reruns passed and are not treated as product failures.
- `make docs-check`, `make tracker-check`, `make contract-check-strict`, `make secret-scan`, and `git diff --check` passed: 38 documents plus 12 ADRs, 526 tracker rows with 77 Done and zero Ready, 386/386 traceability checks, 116/116 validator tests, 179/179 routes, 13/13 versions, 11/11 Compose renders, no high-confidence secret, and no whitespace error. The 362 strict-hardening findings remain open.
- The reviewed frontend-quality input fingerprint is `456ba153da6655b95c155146310372a3e39a3a77300d181ce1c397c936cba800`; it does not claim that the Agent runtime itself is a frontend-quality input or has been release-qualified.

## Security and recovery review

- Node credential material remains in the local state file; atomic replacement reduces partial-write and symlink-following risk but is not encryption at rest.
- Desired-state signatures, expiry checks, mTLS, service mutation, and automatic rollback retain their existing configuration gates. They are not made production-mandatory by this change.
- Version-based duplicate suppression is not a cryptographic monotonic-generation or highest-seen anti-replay protocol. A durable inbox, signed generation envelope, zone epoch, fencing token, checksum binding, and stale-generation rejection remain absent.
- A crash before activation leaves the prior active/LKG state. A crash after active promotion but before matching LKG blocks. A crash after both active and LKG are durable but before state completion recovers bookkeeping without another apply.
- Current activation still operates beneath the configured state directory and may use configurable command execution. Effective daemon-path read-back, non-root typed gateways, production container hardening, and serving continuity under injected failure remain unverified.

## Status

`HDNS-B0012` is **In Progress**, not Done. Exact Docker runtime packaging, Manager-outage/restart smoke evidence, independent QA, effective PowerDNS/Unbound/dnsdist activation and read-back, non-root permissions, durable signed anti-replay state, alert/metrics acceptance, and production recovery evidence remain open. Product, release, UAT, and GA remain **NO-GO / UNVERIFIED**.
