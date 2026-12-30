# HexShield SOA Observed Generation Evidence

Date: 2026-07-26

Scope: bounded HexShield application-record authoritative verification truth for observed-state artifacts that identify DNS serving generation as `soa:<serial>`.

## Source

- Source commit: `ae4a2dfdb7164df0c42f0cc0755b19fe2223f5e3`
- `services/manager-api/internal/api/hexshield.go`: `1d2ea04363bad5ab6a2394d1097534eaab13db3a6be9493263fca345f9077918`
- `services/manager-api/internal/api/hexshield_test.go`: `859e158a41c292874f2bb28b7b364db8bbe5a227203c9304cc9ac168226b74e1`
- `scripts/dev/lab-acme-dns01-agent-writer-smoke.sh`: `e15b4b3285b761d2e196549cda825fc37d13aa9f53086e03b30401a5f610e18d`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `a16a4e4ad8cc842c5e191f14310fe3972981efa672361a56f089f54b141d6088`
- `scripts/quality/check_hexshield_contract_candidate.py`: `935cce50fde2780bedb3dd82002caf4e5c32814f1f5fc73a226558711706bdf3`

## Change

HexShield application-record authoritative verification now accepts independent observed-state evidence whose generation is the exact SOA generation produced by the desired change (`soa:<serial>`), while still accepting the existing Manager change-set generation form and still rejecting stale Manager or stale SOA generation evidence.

The public `desiredGeneration` response remains the Manager change-set generation. The SOA generation is carried only as an internal verification reference derived from the change-set SOA RRset.

## Runtime Evidence

- Artifact: `.hexdns-lab/acme-dns01-agent-writer-ha/smoke-observation.json`
- Artifact SHA-256: `3cc75f79c2ec6408e85351071c1d4e144b369aca5f8f7da0fffe26a5024df7e9`
- Classification: `IMPLEMENTED_AND_RUNTIME_VERIFIED`
- Zone: `acme-agent-1785073977.corp.internal.`
- HexShield FQDN: `hexshield-app.acme-agent-1785073977.corp.internal.`
- Change ID: `cb860bd9-ebee-4b19-b08d-12a2dd195812`
- Observed-state ID: `ed2dad15-0949-441a-b1a7-ac5917a8a45c`
- Authoritative verification: `observed`
- Authoritative verification filter mode: `retained-binding-no-query`
- Writer SOA serial: `2026072503`
- Observed A RRset: `10.20.60.81`, `10.20.60.82`
- Observed sources: hidden primary, secondary 1, secondary 2, site A authoritative VIP, site B authoritative VIP

## Commands

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/work -w /work/services/manager-api golang:1.22-alpine go test ./internal/api -run TestHexShieldApplicationRecordObservedStateUsesIndependentEvidence -count=1 -v` passed.
- `make test-manager` passed.
- `make lab-hexshield-agent-ha-smoke` passed.
- `git diff --check` passed before the source commit.

## Limits

This is bounded local Docker lab evidence. It does not prove production PowerDNS/PostgreSQL, production dnsdist/VIP, production independent observer operation, SecureCommKit/HexShield certificate lifecycle automation, clean-target `HDNS-T0398`, UAT, release, or GA. `HDNS-B0018` remains In Progress.
