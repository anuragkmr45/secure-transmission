# Observability Module

The S14 observability module renders safe Prometheus text metrics for offline
bundle creation and verification.

Current metrics:

- `hexshield_offline_bundle_artifacts_total`
- `hexshield_offline_bundle_bytes_total`
- `hexshield_offline_bundle_external_network_required`
- `hexshield_offline_bundle_verify_ok`

Metric labels are redacted before rendering. The module must not expose tokens,
private keys, passwords, raw ACME DNS-01 values, Authorization headers, or
runtime credentials.
