---
title: Agent enrollment node credential-expiry live DNS-01 evidence
status: current-source evidence
updated: 2026-07-26
truth_classification: IMPLEMENTED_AND_RUNTIME_VERIFIED
---

# Agent Enrollment Node Credential-Expiry Live DNS-01

Source commit `920520dd25ae235432520cb2f523d768190035d7` makes the
Agent enrollment client accept the Manager enrollment credential expiry from
`node.credentialExpiresAt` when the legacy top-level `credentialExpiresAt`
field is absent.

The live ACME DNS-01 Agent writer smoke initially failed during Agent
enrollment with `Manager enrollment credential expiry is missing`. The Manager
enrollment response already populated `node.credentialExpiresAt`; the Agent
client was only reading the top-level field, so it rejected the live Manager
contract before persisting the initial bounded node bearer credential metadata.

The fix adds `credentialExpiresAt` to the Agent enrollment `Node` response model
and falls back to that nested value before applying the existing expiry parser
and state-persistence guard. The regression test
`TestEnrollUsesManagerNodeCredentialExpiry` exercises the Manager response shape
used by the smoke and verifies that `cmdEnroll` persists the Manager-provided
expiry.

This source change is not a HexShield integration-candidate material path under
`scripts/quality/check_hexshield_contract_candidate.py`, so
`evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`
`hexdns_commit_sha` remains pinned to the latest reviewed candidate material
commit rather than this Agent-only compatibility fix.

## Runtime Observation

`make lab-acme-dns01-agent-writer-smoke` passed after the fix. The smoke wrote
`.hexdns-lab/acme-dns01-agent-writer/smoke-observation.json` with SHA-256
`01a63f1b22fd5ed9b0fe59668e8697dc6d74e509c6b66d691f54b72e1d9bf011`.

The retained observation is classified
`IMPLEMENTED_AND_RUNTIME_VERIFIED` for the bounded local lab path:

- zone: `acme-agent-1785072461.corp.internal.`
- challenge FQDN: `_acme-challenge.app.acme-agent-1785072461.corp.internal.`
- Agent source: `hexdns-agent poll-once in lab Docker network`
- writer source: `hexdns-zone-writer Unix socket gateway`
- authoritative source: direct host `dig` against lab `pdns-auth` hidden primary
- present status: Manager intent recorded, Agent writer succeeded, hidden-primary
  TXT observed with TTL `30` and SOA serial `2026072501`
- cleanup status: Manager cleanup intent recorded, Agent writer succeeded,
  hidden-primary TXT absence observed with SOA serial `2026072502`
- cleanup proof: `cleanup_observed`

## Verification

Failure observed before the fix:

```bash
make lab-acme-dns01-agent-writer-smoke
```

Failed at Agent enrollment with `Manager enrollment credential expiry is
missing`.

Passing verification after the fix:

```bash
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/work -w /work/services/agent golang:1.22-alpine go test ./cmd/hexdns-agent -run TestEnrollUsesManagerNodeCredentialExpiry -count=1 -v
make test-agent
make lab-acme-dns01-agent-writer-smoke
git diff --check
```

All listed commands passed after the source change. The lab smoke was followed
by `make lab-down`, and no `lab` containers remained.

## Remaining Gates

This is bounded local Docker/lab Manager-to-Agent enrollment and ACME DNS-01
Agent writer evidence. It does not prove production PostgreSQL or production
PowerDNS behavior, secondary convergence, dnsdist/VIP convergence, production
independent authoritative observation, SecureCommKit or HexShield certificate
lifecycle automation, clean-target `HDNS-T0398`, external acceptance, UAT,
release, production, or GA readiness. `HDNS-B0018` remains In Progress.
