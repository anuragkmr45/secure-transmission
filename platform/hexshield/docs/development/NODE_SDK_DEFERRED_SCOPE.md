# HexShield Node SDK Deferred Scope

Status: EXCLUDED_FROM_WHOLE_APPLICATION_QA_SCOPE_UNTIL_SLICE_SPLIT
Owner: HexShield engineering
Last verified date: 2026-12-23
Verification method: Compared the tracker rows, package manifest and SDK directory with the documented API and CLI entry points.

The tracker rows `SDK-NODE-001` through `SDK-NODE-004` are intentionally deferred. They are not part of the current whole-application human QA entry criteria.

For available integration paths, see the [SDK status page](../../sdk/README.md).
The [REST API](../api/README.md) is the interface for application automation.

## Deferred Rows

| Row ID | Feature | QA disposition |
| --- | --- | --- |
| `SDK-NODE-001` | Node config loader | Deferred until a Node SDK slice is explicitly split and implemented. |
| `SDK-NODE-002` | Node HTTPS server helper | Deferred until a Node SDK slice is explicitly split and implemented. |
| `SDK-NODE-003` | Node mTLS client helper | Deferred until a Node SDK slice is explicitly split and implemented. |
| `SDK-NODE-004` | Node DB/cache/S3 helpers | Deferred until a Node SDK slice is explicitly split and implemented. |

## Current QA Impact

Human QA should not fail the current HexShield application because these SDK helpers are absent. They are not required to test:

- Control-plane REST APIs.
- Docker runtime services.
- Dashboard rendering.
- Envoy/xDS/SDS/backend mTLS.
- Manual DNS.
- Certificate lifecycle.
- Identity and policy runtime.
- Operations, backup/restore, observability, release, and failure-regression gates.

## Future Acceptance Criteria

When the Node SDK slice is started, it must include:

- Exact public API boundary and supported Node versions.
- Config loader tests with unknown-field and secret-redaction coverage.
- HTTPS server helper tests that forbid verification bypasses.
- mTLS client helper tests that fail closed without cert and trust material.
- DB/cache/S3 helper tests that preserve TLS verification.
- No raw private keys, passwords, bearer tokens, session cookies, DNS-01 values, or client secrets in logs, examples, or evidence.
- Dedicated tracker rows, evidence manifests, and documentation.

Until then, the SDK rows remain `DEFERRED`, `NONE`, and `QA_PENDING`.
