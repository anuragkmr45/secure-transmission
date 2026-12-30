---
title: Current support-bundle and observability redaction smokes at a8a896c
status: evidence
scope: Manager observability output and sanitized support-bundle archive checks
owner_role: Security Engineer
last_reviewed_sha: dd8d64790f7b958670e44a11031c146f7dda704d
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: GA-SEC-005;GA-OPS-006;NFR-SEC-004
related_adrs: ADR-0026
---

# Current support-bundle and observability redaction smokes

Evidence:

- Source commit: `a8a896c64ccba3f6e28b913ebd451fa192bcfb08`.
- `make observability-smoke` passed. The run verified the Manager metrics
  endpoint, operations status and diagnostics, active alerts, and an
  acceptance run. The final acceptance run identifier was
  `f4dc4d76-636e-4744-b8de-36b2bfd2138d`.
- `make support-bundle-smoke` passed. The run created support bundle
  `de83965f-13d2-4676-b2a2-ca8d53a9c711`, verified `sanitized=true`, checked
  the manifest redaction policy, confirmed the archive existed in the
  Manager container, and scanned the archive for high-confidence secret
  material.
- The previous smoke failure was a false positive: the archive's
  `observability/metrics.prom` legitimately contains `hexdns_node_*` metric
  names. The smoke checks now reject credential-shaped values, private keys,
  bearer assignments, and secret assignments without rejecting metric names.
- The lab was stopped with `make lab-down`; the project containers and
  Compose network were removed. Named lab data volumes were preserved by the
  supported teardown command.

Evidence paths:

- `scripts/dev/lab-observability-smoke.sh:111-126` — metrics and diagnostics
  assertions, including the high-confidence redaction pattern.
- `scripts/dev/lab-support-bundle-smoke.sh:98-113` — support archive existence
  and redaction scan.
- `services/manager-api/internal/observability/observability.go:182-214` —
  legitimate `hexdns_node_*` metric names emitted by the Manager.
- `services/manager-api/internal/api/backup.go:303-352` — support bundle
  manifest, archive creation, and sanitized metadata.
- `services/manager-api/internal/backup/backup.go:202-281` — JSON sanitizer
  and secret-like key/value policy.

Limitations:

- This is same-daemon lab evidence. It does not prove independent production
  support-bundle review, external redaction sign-off, production PKI or
  certificate lifecycle, failover, broad browser UAT, or clean-target ARM64
  qualification `HDNS-T0398`.
- `make support-secret-scan` remains a separate local-artifact scan. The lab
  smoke verifies the archive inside the Manager container; no raw archive was
  copied into the repository.
