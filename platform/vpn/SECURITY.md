# Security Policy

## Reporting

Treat suspected unauthorized access, unexpected policy allow, audit-chain failure, secret disclosure, CA/key exposure, direct-IP bypass, or loss of critical logging as a security incident. Use the customer's approved offline incident channel; do not place sensitive details or artifacts in a public issue tracker or ordinary email.

Include the release/image/schema versions, UTC timeline, affected component, correlation/decision/audit IDs, security impact, and a checksum of the redacted support bundle. Never include passwords, OTP seeds, session cookies, authorization headers, service-token values, TLS/CA private keys, database dumps, or business payloads.

## Immediate Containment

- Unexpected allow: preserve decision/audit evidence, disable or supersede the narrow affected policy, revoke the relevant service token if compromise is suspected, and inspect gateway policy caching.
- Artifact replay/key mismatch: stop automatic configuration application, preserve the artifact and consumer high-water state, apply a newer signed disable tombstone where needed, and follow `Docs/OPERATIONS.md#ref-operations-25-signed-artifact-consumer-runbook`.
- Secret/token exposure: revoke and rotate it, search audit/use records, and rotate dependent credentials where reuse or derivation is possible.
- Audit-chain failure: restrict writes, preserve database/storage snapshots and access logs, and open an incident. Never rewrite hashes.
- Direct-IP bypass: treat the site as not production-compliant; capture route/firewall evidence and remove the network path under emergency change control.
- CA private-key compromise: disconnect the issuing component and follow the CA-compromise procedure in `Docs/OPERATIONS.md#ref-operations-13-operations-monitoring-incident-response`.

Detailed evidence collection and recovery steps are in `Docs/OPERATIONS.md#ref-operations-24-forward-deployment-engineer-manual`; artifact consumers use `Docs/OPERATIONS.md#ref-operations-25-signed-artifact-consumer-runbook`.

## Supported Releases

The locally approved release manifest is authoritative in an air-gapped campus. Only releases whose images, SBOM, checksums/signature, migration compatibility, and acceptance evidence are present in the internal release repository are supported. Do not deploy an arbitrary branch, mutable image tag, or dependency update directly to production.

## Cryptography Boundary

Do not add bespoke tunnel cryptography. PQC/ML-KEM support belongs in an independently reviewed gateway and standard protocol implementation. The control plane may record and enforce an approved algorithm profile but must never negotiate, derive, log, or store traffic keys.
