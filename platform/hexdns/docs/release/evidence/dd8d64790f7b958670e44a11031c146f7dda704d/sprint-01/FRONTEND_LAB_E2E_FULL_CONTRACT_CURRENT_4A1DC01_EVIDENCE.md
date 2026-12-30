---
title: Current lab frontend full-contract evidence
status: current-source-bounded
scope: HexDNS V1 frontend/API/mock contract and BFF custody lab run
owner_role: QA Lead
last_reviewed_sha: 4a1dc011a0dde25546ca1f03f851edf5ea7104a9
last_reviewed_date: 2026-07-20
supersedes: []
related_requirements: [PRD-UX-001, PRD-SAFE-003, GA-CONTRACT-001]
related_adrs: [ADR-0025, ADR-0029]
---

# Current lab frontend full-contract evidence

## Result

`make lab-e2e-full-contract` passed against committed source
`4a1dc011a0dde25546ca1f03f851edf5ea7104a9`. The isolated run used project
`hexdns_frontend_4a1dc011_t0395-4a1dc011-62227`, started a fresh Manager
database and Manager API, and completed exact teardown.

- PostgreSQL BFF custody passed `16/16` with encrypted shared state, refresh
  rotation, revocation and rate-limit checks.
- API/mock browser contracts discovered, expected and executed `145/145`, with
  zero skipped, flaky or unexpected results.
- The compliance API cases and mock walkthrough boundary both passed.
- Browser artifact scanning, source stability, frontend contract image and
  version parity passed; source fingerprint was
  `dc7187bc24d32cd0229e6216c6bd7182baa0c823150dc0b813f21e3df9ee262a`.
- Lab cleanup reported pass after removing the lab containers/network and the
  nested frontend quality resources.

## Boundary

This is a bounded current-source lab contract run, not independent broad role
UAT, production acceptance, or clean-target `HDNS-T0398` qualification. The
known linux/amd64 Unbound-on-ARM64 emulation warning remains. Production
identity/PKI lifecycle, independent live-role authorization, broad UAT and GA
remain open.
