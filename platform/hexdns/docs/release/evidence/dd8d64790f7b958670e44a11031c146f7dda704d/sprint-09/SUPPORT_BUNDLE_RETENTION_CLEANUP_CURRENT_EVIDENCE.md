# Support Bundle Retention Cleanup Current Evidence

Commit under test: current worktree at `99756d186a241385a24420dd9fbe018ad462b63b`.

Scope: HDNS-M4 backup/support operations hardening for sanitized support-bundle lifecycle management. This adds bounded retention configuration and a Manager cleanup worker that removes expired support-bundle metadata and artifact files.

## Implemented Behavior

- `HEXDNS_SUPPORT_BUNDLE_RETENTION_DAYS` controls support-bundle expiration, with bounds `1..3650` and default `7`.
- `HEXDNS_SUPPORT_BUNDLE_CLEANUP_INTERVAL_SECONDS` controls cleanup cadence, with bounds `60..86400` and default `900`.
- Support-bundle creation uses the configured retention period instead of a hard-coded seven days.
- The Manager process starts a support-bundle cleanup worker alongside the existing certificate-overlap cleanup worker.
- Seed and PostgreSQL stores can purge support-bundle rows expired at an explicit cutoff timestamp.
- The cleanup worker deletes only expired bundle archive/manifest paths that are inside the configured support-bundle directory and are regular files or symlink entries.
- Malformed or missing expiration timestamps are preserved rather than purged by the in-memory store.

## Verification

Passed:

```sh
docker run --rm -v "/Users/anuragkumar/Desktop/hexdns:/work" -w /work/services/manager-api golang:1.22-alpine /usr/local/go/bin/go test ./internal/config ./internal/backup ./internal/api ./internal/store ./cmd/hexdns-manager
make fmt-check
git diff --check
make secret-scan
ruby -e 'require "yaml"; YAML.load_file("deploy/observability/prometheus/prometheus.yml"); YAML.load_file("deploy/observability/alertmanager/alertmanager.yml"); puts "yaml ok"'
```

Results:

- Manager config, backup, API, store, and command package tests passed.
- Go formatting check passed.
- Git whitespace check passed.
- Secret scan found no high-confidence secrets.
- Prometheus and Alertmanager YAML parsed successfully.

Not passed:

- `make docs-check` still fails in strict-path mode because historical retained `.hexdns-airgap-work/...` evidence files referenced by `docs/planning/CODEX_EXECUTION_STATE.yaml` are absent in this local checkout. Reviewed-material hashes for the current changed paths were refreshed; the remaining failure is retained evidence availability, not support-bundle cleanup source drift.

Cleanup:

- Removed untracked temporary `docs.zip`.
- Checked project-named Docker containers, volumes, and images; none were present to remove.

## Remaining Gaps

- No production support-bundle retention/UAT run.
- No production filesystem permission and disk-pressure drill for support-bundle cleanup.
- No production retention policy acceptance for audit/compliance requirements.
- No clean-target `HDNS-T0398`, broad UAT, release, or GA acceptance.
