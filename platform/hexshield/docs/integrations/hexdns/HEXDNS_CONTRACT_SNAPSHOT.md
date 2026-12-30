# HexDNS Contract Snapshot

Status: `STABLE_CONTRACT_PIN_VERIFIED_READ_ONLY`

Current pinned HexDNS candidate commit: `675d90bd44f16c106faac2f15693cf8f5c0e46ed`

Observed clean HexDNS HEAD: `b2647bdeaa9c417c9aeffa7c962044747b81e8d4`

Branch: `deployment-plan`

Version: `0.22.0-rc3`

Contract package: `contracts/hexdns-hexshield/v1`

This is read-only HexShield-side compatibility evidence, not live production
DNS, production application-record proof, or human QA/UAT signoff. The pinned
candidate manifest and package hashes are verified against the sibling HexDNS
repository; the current HexDNS-owned validator is executed independently so
validator hardening after the material pin does not create false contract
drift.

The following passed:

```bash
python3 /home/hexdns-manager/HexDNS/scripts/quality/check_hexshield_contract_candidate.py
npm run qa:hexdns:compat
npm run qa:hexdns:candidate-pin
```

The package covers the dedicated HexShield application-record create/status
contract and ACME DNS-01 contract. Generic HexDNS record CRUD APIs are not accepted as substitutes. Direct PowerDNS,
HexDNS PostgreSQL, zone-file writes, broad DNS credentials, and backend-address
substitution are prohibited. `intent_recorded` and
`desired_state_recorded` remain pending; they are not Agent publication,
authoritative observation, or activation proof.

The newer canonical explicit removal and tombstone endpoints are present in
the HexDNS Manager OpenAPI/runtime and exercised by both repositories:

```text
POST /api/v1/integrations/hexshield/application-record-removals
GET  /api/v1/integrations/hexshield/application-records/{changeId}/tombstone
```

Removal is exact-RRset, idempotent, preserves siblings/unrelated DNS-01 TXT,
and completes only after Agent apply, provider readback, secondary convergence,
authoritative/VIP/resolver absence and independent observation. A released
cross-team candidate package containing those operations is still required for
production compatibility acceptance.

Machine-readable evidence:

```text
evidence/contracts/hexdns/675d90bd44f16c106faac2f15693cf8f5c0e46ed/contract-summary.json
evidence/contracts/hexdns/675d90bd44f16c106faac2f15693cf8f5c0e46ed/contract-diff.json
```

Historical fixture-only pin evidence remains retained at
`cbff86c13fddcbdec984b8e45172c1048288d17e`; it is referenced by regression
tests only and is not the current candidate or live evidence.

Production remains `BLOCKED_EXTERNAL` pending released endpoints/artifacts,
scoped credentials, CA/mTLS trust, safe domains and protected VIP targets,
Agent/authoritative proof, removal-enabled compatibility package, production
custody, independent QA/UAT, and production approval.
