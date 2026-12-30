# Live HexDNS QA Runbook

Status: BOUNDED_LOCAL_LAB_VERIFIED_PRODUCTION_ENDPOINT_PENDING
Owner: HexShield engineering

Use this runbook only after the HexDNS endpoint, trust material, scoped credentials, safe domain, gateway target, and approved execution window are supplied through an approved secret channel. Do not paste raw tokens, private keys, DNS-01 TXT values, or Authorization headers into tickets, logs, evidence, or chat.

## Local Contract Compatibility

Before running live endpoint tests, verify that the local HexDNS repository publishes the dedicated HexShield contract that this HexShield checkout expects and that the pinned candidate has not drifted:

```sh
HEXDNS_REPO_ROOT=/home/hexdns-manager/HexDNS npm run qa:hexdns:candidate-pin
HEXDNS_REPO_ROOT=/home/hexdns-manager/HexDNS npm run qa:hexdns:compat
```

These commands read only local contract files and Git metadata. They do not contact production systems, mutate DNS, use credentials, or create live HexDNS evidence. They must pass before application-record live tests are useful.

## Current Bounded Local Lab Evidence

The [application record check](../../evidence/live-hexdns/application-record-live.json)
read an existing change ID after the Agent published it. The
[combined lab check](../../evidence/live-hexdns/full.json) verified Manager
and Agent status, authoritative observation, DNS-01 cleanup evidence and
application-record observation using reserved test names. These HexShield
checks read previously published state in a local Docker environment.

The checks leave production compatibility, full activation through step-ca,
Envoy, identity, policy, backend mTLS and the independent probe unverified.
See the [contract snapshot](../integrations/hexdns/HEXDNS_CONTRACT_SNAPSHOT.md)
for exact record removal, tombstone support and the outstanding release requirement.
Independent QA, UAT and release approval remain separate.

## Required Commands

```sh
npm run qa:hexdns:compat
npm run qa:hexdns:candidate-pin
npm run qa:hexdns:contract
npm run qa:hexdns:dns01-live
npm run qa:hexdns:application-record-live
npm run qa:hexdns:authoritative-live
npm run qa:hexdns:cleanup-live
npm run qa:hexdns:full
```

The `compat` and `candidate-pin` checks above operate on local files. The remaining live suites require `HEXDNS_LIVE_TESTS_ENABLED=true`. Record a skipped suite as `SKIPPED`. A missing endpoint, unsafe domain, missing scoped credential file, broad scope, direct PowerDNS credential, direct HexDNS database credential, zone-file path, or missing application-record contract is reported as `BLOCKED_EXTERNAL`, not passed.

## Required Environment

```sh
export HEXDNS_LIVE_TESTS_ENABLED=true
export HEXDNS_LIVE_TEST_DOMAIN=app.hexshield.test
export HEXDNS_MANAGER_API_URL=https://hexdns-manager.example.test
export HEXDNS_SCOPED_TOKEN_FILE=/run/secrets/hexdns-dns01-token
export HEXDNS_SCOPES=dns01:read,dns01:present,dns01:cleanup,dns01:check,dns01:zone:hexshield.test.
```

The default domain policy allows only `.test`, `.example`, `.invalid`, or `.localhost` names. Non-test domains are refused by default. Use `HEXDNS_ALLOW_NON_TEST_DOMAIN=true` only for an approved production drill with a documented change window.

`npm run qa:hexdns:contract` is read-only. It checks the DNS-01 capabilities endpoint and does not create, check, or clean up TXT records. DNS-01 live suites accept either an aggregate `dns01` scope or the narrower `dns01:read`, `dns01:present`, `dns01:cleanup`, `dns01:check`, and `dns01:zone:<zone>.` scope set.

For application-record live tests, HexShield also requires a dedicated published application-record contract:

```sh
export HEXDNS_APPLICATION_RECORDS_ENABLED=true
export HEXDNS_APPLICATION_RECORD_CONTRACT_VERSION=hexdns-hexshield-application-record-v1
export HEXDNS_SCOPES=dns01:read,dns01:present,dns01:cleanup,dns01:check,dns01:zone:hexshield.test.,hexshield:read,hexshield:application_records:write
```

The application-record token must also be narrowed with HexDNS `hexshield:zone:`, `hexshield:environment:`, `hexshield:site:`, `hexshield:application:`, `hexshield:fqdn:`, `hexshield:record-type:`, `hexshield:gateway:`, `hexshield:gateway-value:`, and `hexshield:max-ttl:` scopes appropriate for the safe test application.

Generic HexDNS record CRUD is not an acceptable substitute for the application-record contract.

## Refused Inputs

The live QA commands fail closed if any of these are present:

```text
POWERDNS_API_URL
POWERDNS_API_KEY
HEXDNS_DATABASE_URL
HEXDNS_POSTGRES_URL
HEXDNS_ZONE_FILE
HEXDNS_ADMIN_TOKEN
HEXDNS_TOKEN
```

HexShield must use the HexDNS Manager API only. It must not call PowerDNS directly, write to HexDNS PostgreSQL, write zone files, or require broad DNS admin permissions.

## Evidence Rules

Write live evidence under:

```text
evidence/live-hexdns/
```

Evidence must distinguish `SKIPPED`, `BLOCKED_EXTERNAL`, `FAILED`, and `PASSED`. Fixture or manual DNS evidence must not be labelled live HexDNS evidence. Raw DNS-01 TXT values, bearer tokens, Authorization headers, private keys, passwords, and client secrets must remain redacted.

Human QA and UAT remain separate signoff gates even after the live HexDNS commands pass.
