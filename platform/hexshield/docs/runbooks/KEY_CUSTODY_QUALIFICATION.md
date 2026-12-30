# Key Custody Qualification Runbook

Status: LOCAL_SOFTWARE_GATE_WITH_EXTERNAL_APPROVALS
Owner: HexShield engineering
Last verified date: 2026-08-05
Verification method: `npm run qa:key-custody`

Use this runbook to verify HexShield-owned custody software behavior and to collect production-owner evidence. Do not paste raw secrets, private keys, HSM PINs, token values, Authorization headers, or backup keys into evidence.

## Local Software Gate

Run:

```bash
npm run qa:key-custody
npm run qa:restore:checkpoint-custody
node --test test/key-custody.test.js
npm run cp4:secret-rotation-smoke
npm run secret-scan
```

The local gate passes only when:

- the required key inventory is complete;
- `development-protected-filesystem` owner-only development files pass;
- broad local files fail closed;
- `docker-secret` references are name-only and do not expose values;
- `pkcs11`, `tpm`, `hsm`, and `external-secret-store` fail closed without approved runtime evidence;
- `softhsm-fixture` is labelled `TEST_FIXTURE_ONLY` and rejected as production proof;
- restore checkpoint verification accepts protected local audit-checkpoint metadata only as lab evidence;
- production restore checkpoint verification fails closed without approved `audit-checkpoint` custody metadata;
- remaining open P0/P1 findings and missing production approval remain explicit blockers.

## Production Qualification

Production qualification requires a named approved provider and authorized evidence for the relevant key classes.

Required evidence:

- provider model and version;
- firmware or service version;
- environment and site;
- scoped policy for each key class;
- proof that only approved service identities can resolve handles;
- provider outage fails closed;
- wrong handle is rejected;
- stale key version is rejected;
- rotation and overlap are supported;
- retirement or destruction policy is tested;
- security and operations approvers sign the result.

Record the result in `evidence/approvals/key-custody-approval.json`. Leave approval fields as `PENDING_HUMAN_APPROVAL` until real signoff exists.

For restore checkpoint custody, run:

```bash
npm run qa:restore:checkpoint-custody
```

This gate proves local lab checkpoint verification and negative production fail-closed behavior for missing custody metadata, wrong key class, development filesystem fallback, SoftHSM fixture, and unapproved HSM reference. It is not production checkpoint-custody approval, production DR/PITR proof, independent QA, UAT, or production readiness.

## Fixture Boundary

SoftHSM or any software HSM fixture can test code paths, request shape, handle validation, and fail-closed behavior. It is never production HSM proof.

## Current Blockers

- production key-custody and restore checkpoint-custody approval are absent;
- production provider runtime evidence is absent;
- four open P1 security findings remain under SEC-M2/SEC-M3 handling after local closure of `HS-SEC-0008`, `HS-SEC-0013`, `HS-SEC-0014`, `HS-SEC-0015`, and `HS-SEC-0017`;
- independent QA and UAT are absent.
