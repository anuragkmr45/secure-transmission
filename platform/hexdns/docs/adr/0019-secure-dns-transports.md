# ADR 0019: Secure DNS Transport Foundation

Status: Accepted

## Context

HexDNS Airgap currently serves classic UDP/TCP DNS in lab and HA profiles. Production operators will eventually need encrypted DNS listener support for internal clients, but the product must not introduce public CA, ACME, SaaS, or external dependency assumptions.

## Decision

Slice 21 adds a disabled-by-default secure DNS transport foundation:

- Manager stores secure DNS policies, listeners, certificate metadata, and probe results.
- DoT and DoH are modeled as dnsdist-renderable listener stanzas.
- DoQ is modeled but reported as unsupported until a QUIC-capable dnsdist runtime is validated.
- Certificates use internal CA/PKI metadata and local file paths only.
- Private certificate key material is never accepted in API payloads and is never stored, logged, included in metrics, or included in support bundles.
- Agent rendering writes dnsdist listener configuration from desired state, but real listener enablement remains opt-in through `HEXDNS_SECURE_DNS_ENABLED=true` and explicit desired-state delivery.

## Rationale

Encrypted DNS is useful for internal client privacy and control-plane hardening, but it is operationally risky if enabled implicitly. Keeping it disabled by default preserves the proven UDP/TCP path and avoids breaking existing air-gapped deployments.

## Consequences

- Classic DNS remains the default serving path.
- Secure DNS APIs can be used for planning and rendering before runtime listener enablement.
- DoT/DoH can be rendered for dnsdist where certificate/key files are locally present.
- DoQ is honestly surfaced as unsupported in the current foundation.
- Public ACME is not supported.

## Known Limitations

- This slice does not start live DoT/DoH listeners in the default lab.
- DoQ/QUIC support is not proven.
- Certificate issuance is metadata-only here and relies on existing internal PKI foundations.
- Production certificate rotation and live listener reload remain future hardening work.
