# ACME cleanup preserves provider-only TXT siblings at `65b7e63`

## Verified from code

- `services/manager-api/internal/api/acme_dns01.go:260-274` passes the requested
  challenge value into the Manager-absent cleanup retry path.
- `services/manager-api/internal/api/acme_dns01.go:542-626` reads the exact
  provider RRset, removes only the requested value, preserves all other provider
  values, and verifies the resulting RRset through the existing provider
  mutation fence before returning success.
- `services/manager-api/internal/api/acme_dns01_test.go:302-342`
  (`TestACMEDNS01CleanupRetryPreservesProviderOnlyTXTValues`) proves that a
  provider-only sibling remains after retrying cleanup for a stale value whose
  Manager row is already absent.

## Verification

- `docker run --rm -v "$PWD/services/manager-api:/src" -w /src golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01' -count=1` — PASS.
- `make test-manager` — PASS.
- `make fmt-check` — PASS.
- `make lint` — PASS for Manager and Agent vet.
- `make lab-zone-change-set-qa` — PASS with real PostgreSQL, migrations 031–042,
  provider fencing, ACME pending activation, and exact cleanup.

## Boundary

This is a bounded cleanup retry correction. It does not make Manager and an
external DNS provider one distributed transaction, add the asynchronous ACME
outbox/Agent delivery lane, or issue, install, renew, revoke, or rotate workload
certificates. Those workload certificate responsibilities remain with approved
site PKI or SecureCommKit/HexShield; HexDNS publishes only authorized temporary
`_acme-challenge` TXT proof.

Independent provider/authoritative DNS observation, production SecureCommKit or
site-PKI acceptance, and broad UAT remain open. Product, release, production,
and GA status remain **NO-GO / UNVERIFIED**.
