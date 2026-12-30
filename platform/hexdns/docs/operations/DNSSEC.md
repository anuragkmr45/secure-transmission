# DNSSEC For Internal Air-Gapped Zones

Slice 20 adds a DNSSEC foundation for internal authoritative zones. DNSSEC is disabled by default and must be explicitly enabled with:

```text
HEXDNS_DNSSEC_ENABLED=true
```

The default mode is planning and validation only. HexDNS can store DNSSEC policy/status metadata, ask the configured DNS provider for DNSSEC capability/status, export public DNSKEY/DS trust-anchor material where supported, and render Unbound trust-anchor configuration to agents.

## Supported Flow

1. Review current DNSSEC status:
   `GET /api/v1/zones/{id}/dnssec`
2. Generate a non-mutating plan:
   `POST /api/v1/zones/{id}/dnssec/plan`
3. Validate provider support/status:
   `POST /api/v1/zones/{id}/dnssec/validate`
4. Enable only in lab/dev after explicit config:
   `POST /api/v1/zones/{id}/dnssec/enable`
5. Publish public trust anchors to resolver desired state:
   `GET /api/v1/zones/{id}/dnssec/trust-anchor`

## Provider Behavior

The PowerDNS provider boundary includes DNSSEC status, enable, disable, and trust-anchor export methods. If the configured PowerDNS build or API does not support the required DNSSEC endpoint, HexDNS returns an explicit unsupported result instead of pretending DNSSEC is active.

The lab smoke accepts either:

- a supported path with provider-reported DNSSEC status, or
- a documented unsupported path with clear provider/status metadata.

## Agent Rendering

Agents render Unbound trust-anchor config only when trust anchors are present in desired state. The rendered trust-anchor file contains public DS/DNSKEY material only.

Private DNSSEC signing keys are never represented in Manager APIs, logs, metrics, diagnostics, backups, or support bundles. If a DNS engine stores private signing keys locally, those remain engine-local and are outside support-bundle collection.

## Observability

Metrics:

- `hexdns_dnssec_zones_total{status,provider}`
- `hexdns_dnssec_validation_total{result}`
- `hexdns_dnssec_key_rollover_due_total`

Alerts:

- `DNSSECValidationFailed`
- `DNSSECTrustAnchorMissing`
- `DNSSECKeyRolloverDue`

## Smoke Test

Run:

```sh
make lab-dnssec-smoke
```

The smoke confirms DNSSEC is disabled by default, planning is non-mutating, enablement is blocked until explicitly configured, validation returns an honest provider status, and metrics do not expose private key markers.

## Limitations

- DNSSEC is not enabled by default.
- DNSSEC key generation and private-key custody remain provider/engine concerns in this foundation.
- Automated key rollover execution is not implemented.
- Public parent-zone DS publication is out of scope for air-gapped internal zones.
- Full production DNSSEC signing policy requires operator approval and key-custody decisions.
