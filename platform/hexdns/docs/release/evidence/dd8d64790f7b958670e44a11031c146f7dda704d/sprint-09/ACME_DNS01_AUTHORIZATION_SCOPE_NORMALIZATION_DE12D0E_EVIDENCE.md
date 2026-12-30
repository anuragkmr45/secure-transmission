---
title: ACME DNS-01 authorization scope normalization evidence
status: current-source evidence
source_sha: de12d0ea0a3386a79d6e978835e1d8ba12edd610
scope: Manager ACME DNS-01 authorization of API-token requests
---

# ACME DNS-01 authorization scope normalization

## Result

The Manager now authorizes an API token's ACME DNS-01 zone scope through the
same canonical parser used when scopes are projected and issued. Case,
whitespace, and a missing trailing dot no longer create an inconsistent
authorization result; different zones, malformed zones, and wildcards remain
denied.

## Evidence

Evidence:

- `services/manager-api/internal/api/acme_dns01.go:720-731` canonicalizes each
  candidate scope before comparing it with the normalized requested zone.
- `services/manager-api/internal/api/acme_dns01.go:735-764` provides the shared
  case-insensitive prefix and zone-normalization helpers.
- `services/manager-api/internal/api/acme_dns01_test.go:136-174` verifies
  legacy case/whitespace/no-dot acceptance plus different-zone, wildcard, and
  malformed-scope rejection.
- Dockerized `make test-manager` and `make fmt-check` passed at source
  `de12d0ea0a3386a79d6e978835e1d8ba12edd610`.

## Limits

This is a bounded authorization-consistency correction. It does not create the
separated SecureCommKit/cert-manager automation lane, issue or rotate workload
certificates, or qualify production PKI, independent UAT, failover, release,
GA, or clean-target `HDNS-T0398`.
