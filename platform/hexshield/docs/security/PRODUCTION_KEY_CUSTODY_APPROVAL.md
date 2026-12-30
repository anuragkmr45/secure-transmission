# Production Key Custody Approval

Status: PENDING_HUMAN_APPROVAL
Owner: HexShield engineering
Last verified date: 2026-08-05
Verification method: `npm run qa:key-custody`

This file is the approval package template for production key custody. It is not an approval and must not be used to claim production readiness.

## Scope

The approval must cover these key classes before a production-ready claim:

- offline root CA
- intermediate CA
- ACME provisioner
- gateway server keys
- gateway client keys
- backend server keys
- device keys
- workload keys
- HexShield inter-service keys
- xDS credentials
- SDS credentials
- Keycloak realm-signing keys
- OIDC client secrets
- OPA bundle-signing keys
- deployment-signing keys
- audit-checkpoint keys
- release-signing keys
- backup-encryption keys

## Required Approval Fields

The signed approval evidence must include:

- provider
- hardware or software model
- firmware or version
- environment
- keys covered
- qualification commands
- results
- limitations
- security approver
- operations approver
- approval date
- expiry or review date
- signature or approval reference

Codex must leave these fields pending unless an authorized owner supplies real approval evidence.

## Current Local Result

`npm run qa:key-custody` validates the current key inventory and local provider behavior:

- `development-protected-filesystem` accepts owner-only local files and rejects broad permissions.
- `docker-secret` validates name-only references without reading secret values.
- `pkcs11`, `tpm`, `hsm`, and `external-secret-store` fail closed without approved runtime evidence.
- `softhsm-fixture` is allowed only as `TEST_FIXTURE_ONLY` local evidence and is rejected for production custody.

Open P1 security findings and missing production approver evidence keep HXV1-M2 below the macro exit gate.

## Non-Claims

This package does not contain production credentials, HSM PINs, private keys, OIDC client secrets, OPA signing keys, release-signing keys, backup-encryption keys, raw DNS-01 values, human QA signoff, UAT signoff, or production approval.
