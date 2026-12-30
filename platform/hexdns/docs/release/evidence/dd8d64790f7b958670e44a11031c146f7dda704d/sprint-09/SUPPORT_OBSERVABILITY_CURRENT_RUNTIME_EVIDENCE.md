# Support Observability Current Runtime Evidence

Source base under test: `f43b83f088977ac08f5ab83a41a69435ba69452a`.

Recorded at: `2026-07-27T19:53:05+05:30`.

Scope: M4 observability/support maturity increment. This is a Docker lab runtime refresh of the Manager observability and support-bundle redaction smokes. It proves current metrics, ops status, diagnostics, active alerts, acceptance-run persistence through the human-principal boundary, and support-bundle archive sanitization. It is not production monitoring retention, alert-routing acceptance, external redaction sign-off, production PKI lifecycle, broad browser UAT, or clean-target `HDNS-T0398`.

## Source Correction

The first current-source `make observability-smoke` run failed with HTTP `403` because the smoke used a machine API token to create an ops acceptance run. The current Manager route deliberately requires a human principal for `POST /api/v1/ops/acceptance/run`.

`scripts/dev/lab-observability-smoke.sh` now:

- logs in with the lab human session;
- creates a narrow machine API token with only `ops:read` and `diagnostics:read`;
- uses the machine token for read-only metrics/status/diagnostics/alerts and acceptance-run readback;
- uses the human session for the acceptance-run mutation.

## Runtime Commands

Passed after the smoke correction:

- `bash -n scripts/dev/lab-observability-smoke.sh`
- `make lab-up`
- `make observability-smoke`
- `make support-bundle-smoke`
- `make lab-down`
- `docker volume rm lab_manager-db-data lab_pdns-db-data`
- Post-cleanup Docker/resource audit:
  - no project-scoped lab/HexDNS containers
  - no project-scoped lab/HexDNS volumes
  - no project-scoped lab/HexDNS images
  - no audited transient workspace artifact directories

## Observed Behavior

The observability smoke verified:

- `/metrics` includes `hexdns_http_requests_total`;
- `/metrics` includes `hexdns_db_ready`;
- metrics output does not contain high-confidence secret markers;
- `GET /api/v1/ops/status` returns a Manager summary;
- `GET /api/v1/ops/diagnostics` returns redaction metadata and no high-confidence secret markers;
- `GET /api/v1/ops/metrics-summary` succeeds;
- `GET /api/v1/ops/alerts/active` returns a data envelope;
- `POST /api/v1/ops/acceptance/run` succeeds through the human session;
- `GET /api/v1/ops/acceptance/runs/{id}` succeeds through the narrow machine token.

The support-bundle smoke verified:

- `POST /api/v1/support-bundles` returns an ID and `sanitized=true`;
- support-bundle manifest includes `redactionPolicy`;
- support-bundle download metadata returns a storage path;
- the archive exists inside the Manager container;
- extracted archive content does not contain high-confidence secret markers.

## Runtime Facts

- Acceptance run ID: `ba08460f-c14c-421c-a3a2-6678ac30165c`
- Support bundle ID: `4c431130-735a-4ca7-9369-3eaae916e4ac`
- Initial failed command: `make observability-smoke`
- Initial failure: HTTP `403` from the prior machine-token acceptance-run path

## Slice Validation

Passed:

- `make docs-check`
- `PYTHONDONTWRITEBYTECODE=1 python3 scripts/quality/update_active_execution_index.py --validate-only`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `make tracker-check`

## Source Fingerprints

- `scripts/dev/lab-observability-smoke.sh`: `aa08dab51e2cc55ef77f6273e9e8a84cfaad4e5907790a7e856d1a42e5464c9f`
- `scripts/dev/lab-support-bundle-smoke.sh`: `3e62dcaf52a5b0328fa6ee6dc475401fb8065f2221b34923daae7bbd5a57858b`

## Remaining Gaps

- No production monitoring retention or alert-routing acceptance.
- No external support-bundle redaction sign-off.
- No production PKI/certificate lifecycle proof.
- No broad browser UAT.
- No clean-target `HDNS-T0398` qualification.
- No release or GA acceptance.
