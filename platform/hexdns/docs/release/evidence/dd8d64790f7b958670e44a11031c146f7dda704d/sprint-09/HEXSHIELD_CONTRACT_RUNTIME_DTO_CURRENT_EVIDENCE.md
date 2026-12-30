# HexShield Contract Runtime DTO Evidence

Date: 2026-07-26
Source commit: 65e8887c010f1dd8ae230ec9a8c88ca39baddbcd
Classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

## Scope

HexShield application-record runtime responses now return the contract-facing DTOs for desired and observed evidence instead of leaking internal Manager storage models.

The changed public surfaces are:

- `GET /api/v1/integrations/hexshield/application-records/{changeId}`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}/desired-state`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}/observed-state`
- `GET /api/v1/integrations/hexshield/application-records/{changeId}/authoritative-verification`

## Evidence

- `services/manager-api/internal/api/hexshield.go` now projects desired RRsets to `name`, `type`, `ttl`, and `values` only.
- `services/manager-api/internal/api/hexshield.go` now projects observed state from independent observer artifacts to compact contract fields and rejects incomplete authoritative evidence.
- Authoritative verification evidence now requires numeric SOA serial, dnsdist/VIP result, secondary-transfer state, and complete observed RRset values before observed success can be returned.
- `services/manager-api/openapi/openapi.yaml` now advertises `HexShieldApplicationRecordSet`, `HexShieldApplicationObservedState`, `HexShieldZoneDesiredState`, `HexShieldDesiredStateResponse`, and `HexShieldIndependentObserverEvidence` instead of internal `ZoneDesiredRecordSet` or `ZoneObservedState`.
- `services/manager-api/internal/api/hexshield_test.go` asserts public responses do not expose internal fields such as `recordSetHash`, `schemaVersion`, `zoneGeneration`, `artifact`, `zoneDigest`, or observer storage IDs.

## Verification

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestHexShield' -count=1`
- `make test-manager`

Both commands passed before evidence synchronization.

## Limits

This is bounded Manager API, Manager OpenAPI, and contract-runtime DTO evidence. It does not add new production DNS/VIP proof, production independent observer proof, external HexShield acceptance, clean-target HDNS-T0398 proof, UAT, release, or GA evidence.
