# Certificates Package

S10 implements the local certificate material inspection model.

Implemented:

- certificate, chain, trust bundle, and private-key path inspection
- owner-only private-key permission checks
- public material checks that reject group/world-writable files
- expiry health and renewal metadata calculations
- targeted denylist/revocation matching by identity, serial number, or fingerprint
- redacted JSON summaries for `hexshield cert inspect`

Security boundaries:

- This package does not generate private keys.
- This package does not issue certificates.
- This package does not contact step-ca or any ACME server.
- This package does not contact HexDNS, PowerDNS, PostgreSQL, or zone files.
- Private-key files are inspected with filesystem metadata only; private-key bytes are not read or printed.
- Operator output redacts the private-key path and never includes private-key material.

See `docs/runbooks/CERTIFICATE_MATERIAL_AND_ROTATION.md` for the S10 operator runbook.
