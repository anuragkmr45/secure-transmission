# ADR 0006: Node Agent Enrollment, Desired State, And Safe Apply

## Status

Accepted for Slice 8 implementation.

## Context

HexDNS Airgap must run on-premises and continue serving DNS from last-known-good data-plane configuration when the Manager API is unavailable. Manager-to-PowerDNS lab integration proves the DNS engine boundary, but production deployments also need managed DNS nodes that can enroll, authenticate, poll desired state, render local config, apply safely, report health, and roll back.

## Decision

Slice 8 introduces Manager node APIs and Agent control-channel foundations:

- Enrollment tokens are one-time bearer tokens.
- The Manager stores enrollment tokens as hashes and returns the raw token only at creation.
- Enrolled agents receive a dev/lab bearer node credential.
- The Manager stores node credentials as hashes and authenticates `/api/v1/agent/*` independently from user/API-token auth.
- Disabled nodes cannot use their node credential to fetch desired state.
- mTLS remains a package boundary in this slice; production PKI issuance, certificate rotation, and CA policy are deferred.

Agents poll desired state instead of receiving pushes:

- Desired state includes node roles, site, internal zones, trusted CIDRs, backend pools, service ports, and strict-air-gap mode.
- The Agent renders PowerDNS, Unbound, and dnsdist config deterministically into a staged directory.
- Each staged render includes a manifest and checksums.
- The Agent tolerates Manager downtime by keeping active/last-known-good local state.

Safe apply is file-level and disabled by default:

- `HEXDNS_AGENT_ALLOW_APPLY=false` by default.
- Promotion from staged to active requires explicit config/env enablement.
- Previous active config is retained as rollback source.
- Rollback restores the previous active config and updates the last-known-good marker.
- Real service reload is disabled by default through `HEXDNS_AGENT_ALLOW_SERVICE_RELOAD=false`.

Service control is abstracted:

- Slice 8 includes a no-op controller for dev/test.
- A systemd controller boundary exists but does not call `systemctl` yet.

## Consequences

- Lab validation can prove enrollment, desired-state polling, render, file promotion, heartbeat, preflight, service-health, and config-apply reporting without changing production paths.
- The DNS data plane can keep using last-known-good local files if Manager is unavailable.
- Bearer node credentials are acceptable only as a dev/lab bridge toward mTLS.
- Production PKI, signed desired state, real service reload, post-apply health gates, and automatic rollback after reload failure remain future slices.
