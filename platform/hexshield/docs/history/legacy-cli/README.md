# Legacy CLI Architecture Archive

Status: HISTORICAL_ARCHIVE
Owner: HexShield engineering
Last verified date: 2026-08-05

HISTORICAL DOCUMENT
This file describes the pre-control-plane HexShield CLI-only architecture.
It is not the current HexShield product architecture and must not be used as implementation evidence.

The historical CLI/toolkit checkpoint is:

```text
9f29dcd0174e6aa7d829797f9a04f9b24972d581
```

That checkpoint had configuration validation, redaction, transport policy helpers, DNS-01 adapter tests, certificate diagnostics, static renderer output, native TLS helper output, offline packaging, audit, device planning, setup, doctor, and CLI workflows. It did not contain the Docker-first API, PostgreSQL, worker, outbox/inbox, dashboard, xDS, SDS, Envoy runtime, backend mTLS runtime, Keycloak/BFF, OPA, certificate lifecycle automation, observability, backup/restore, HA, or release-candidate qualification that define current HexShield V1.

The current CLI remains supported as an administration and diagnostic interface. Do not delete useful CLI implementation merely because it originated in the historical architecture.
