# ADR 0018: DNSSEC Foundation For Internal Air-Gapped Zones

## Status

Accepted for Slice 20.

## Context

HexDNS already models protected DNS workflows, HA topology, TSIG-secured zone transfer, and resolver strict air-gap behavior. Internal authoritative zones may also require DNSSEC signing and resolver trust-anchor distribution, but production DNSSEC introduces private-key custody, rollover, provider compatibility, and operational recovery concerns.

## Decision

Slice 20 adds DNSSEC as an optional, disabled-by-default foundation:

- Manager stores DNSSEC policy, public key metadata, zone status, public trust anchors, and rollover-plan metadata.
- Manager exposes DNSSEC planning, validation, enable/disable, and trust-anchor APIs.
- Provider integrations use a DNSSEC boundary for status, enable, disable, and public DNSKEY/DS export.
- PowerDNS support is honest: unsupported provider/API behavior is reported as unsupported instead of simulated.
- Agents can render Unbound trust-anchor config from public DS/DNSKEY material.
- Observability includes DNSSEC status, validation, and rollover-review signals.

## Safety Defaults

`HEXDNS_DNSSEC_ENABLED=false` by default. Enable/disable endpoints require `dns:apply`, an idempotency key, and explicit configuration.

Private DNSSEC keys are not modeled in Manager responses and must not appear in logs, metrics, diagnostics, support bundles, or backups. Public DNSKEY/DS material may be stored and rendered as trust anchors.

## Consequences

Operators can plan DNSSEC adoption and validate provider support without mutating live DNS. Resolver trust anchors can be distributed by desired state once public anchor material exists.

Private signing-key generation, custody, rollover execution, and incident recovery remain future production-hardening work.

## Known Limitations

- No automated DNSSEC key rollover execution.
- No DNSSEC private-key backup/export policy.
- No public parent delegation workflow.
- PowerDNS DNSSEC behavior depends on the configured image/API capabilities.
- DNSSEC validation smoke passes either a supported path or a documented unsupported path; it does not fake signing support.
