---
title: ACME DNS-01 capability-scope canonicalization evidence
status: current-source evidence
source_sha: f8ff67909895fc5d2f80fe3899bc4735169a8b61
scope: Manager ACME DNS-01 capability scope projection and focused validation
---

# ACME DNS-01 capability-scope canonicalization

## Result

The Manager now projects only valid, canonical `dns01:zone:<zone>.` scopes in
the ACME DNS-01 capabilities response. The projection accepts case and
whitespace variations, rejects wildcard and malformed zone values, and removes
duplicates. Authorization remains unchanged and continues to use the same
canonical zone comparison.

## Evidence

Evidence:

- `services/manager-api/internal/api/acme_dns01.go:739-760` trims the scope,
  compares the scope prefix case-insensitively, normalizes the zone through
  `validation.NormalizeZoneName`, and deduplicates the canonical result.
- `services/manager-api/internal/api/acme_dns01_test.go:103-116` verifies
  canonicalization, malformed/wildcard rejection, and duplicate suppression.
- Dockerized `make test-manager` passed all Manager packages, including the
  ACME API suite. `make fmt-check` passed.
- The subsequent `make frontend-quality-image` and `make frontend-quality-all`
  run passed BFF custody `16/16`, BFF/OIDC/TLS `108/108`, and browser/API/mock
  contracts `144/144` with zero skipped, flaky, or unexpected tests.
- `make ci` passed documentation/tracker/traceability, validator `140/140`,
  OpenAPI `191/191`, Dockerized Manager/Agent tests, DNS, workflow, secure
  Agent, service-health, HA DNS, scheduler QA `61/61` across 41 migrations,
  security smokes, and exact cleanup.

## Limits

This is a bounded capability-projection correction. It does not create the
missing separated SecureCommKit/cert-manager automation lane, issue or rotate
workload certificates, or qualify production PKI, independent UAT, failover,
release, GA, or clean-target `HDNS-T0398`.

