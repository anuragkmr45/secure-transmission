# HexShield Policy Profiles

S1 maps operator intent to explicit policy gates. Profiles do not implement TLS themselves; they validate that later transport, adapter, renderer, and SDK slices cannot start from unsafe config.

| Profile | Production allowed | Plain HTTP | mTLS required | Notes |
| --- | --- | --- | --- | --- |
| `dev-local` | No | Dev/lab only | No | Local development profile. Never valid for `stage` or `prod`. |
| `tls-server` | Yes | No | No | Standard HTTPS/TLS server profile. |
| `mtls-service` | Yes | No | Yes | Service-to-service mTLS profile. |
| `mtls-device` | Yes | No | Yes | Device-to-server mTLS profile. |
| `db-native-tls` | Yes | No | No | Native DB/cache/object-storage TLS policy. |
| `legacy-sidecar` | Yes | No production HTTP | No | Allows only loopback plaintext boundaries for later sidecar renderers. |
| `mesh-strict-mtls` | Yes | No | Yes | Strict service mesh mTLS profile. |
| `pq-tls-experimental` | Only with explicit governance in stage/prod | No | No | Experimental hybrid post-quantum TLS profile. Not a production default. |

## mTLS Profiles

`mtls-service`, `mtls-device`, and `mesh-strict-mtls` require:

- `mtls.enabled: true`
- `mtls.client_auth: required` or `mtls.require_client_certificate: true`
- client certificate verification not disabled

## TLS 1.2 Exceptions

Production defaults to TLS 1.3. TLS 1.2 is accepted only when all of these are true:

- `tls_policy.allow_tls12_fallback: true`
- `tls_policy.tls12_exception.approved: true`
- `tls_policy.tls12_exception.ticket` is non-empty

SSLv2, SSLv3, TLS 1.0, and TLS 1.1 are always rejected.

## Post-Quantum TLS Guard

`pq-tls-experimental` is isolated from normal production profiles. In `stage` or `prod`, it requires:

- `pq_tls.experimental: true`
- `pq_tls.production_exception: true`
- `pq_tls.governance_ticket` with a non-empty approval reference

This creates a future crypto-agility path without making experimental TLS a default production setting.
