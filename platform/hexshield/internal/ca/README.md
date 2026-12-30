# CA Package

S8 adds the CA provider contract and the step-ca private ACME configuration skeleton. S9 adds DNS-01 dry-run orchestration for the future step-ca private ACME flow.

Implemented:

- `internal/ca/provider.js` defines the generic CA provider contract, capabilities validation, typed errors, and safe config summaries.
- `internal/ca/stepca/client.js` validates step-ca private ACME directory and trust settings without issuing certificates.
- `internal/ca/stepca/dry-run.js` simulates order, DNS-01 challenge, DNS present/check, ACME validation, and cleanup without live CA or DNS dependencies.

Not implemented in S9:

- Live ACME order creation.
- Live DNS-01 challenge orchestration.
- Live certificate issuance.
- Certificate material storage.
- Renewal or revocation.
- Live step-ca network calls.

All future CA work must preserve the repository security invariants: production paths require HTTPS/TLS or mTLS, private keys and tokens must not be logged, and raw DNS-01 TXT values must remain redacted.
