---
title: Independent clean-lab frontend contract at 27c8a32
status: Review
owner_role: QA Lead
---

# Independent clean-lab frontend contract at `27c8a32`

## Evidence

The supported independent lab workflow ran at current committed source
`27c8a32540c39c364236bf5937693487d3767223`:

```text
make lab-e2e-full-contract
```

The workflow used a fresh PostgreSQL-backed BFF custody lane and an isolated
Dockerized frontend contract project on the native Docker Desktop
`linux/aarch64` daemon (`29.5.3`). Results were:

- BFF server-side token custody: 16/16.
- Exact frontend browser/API/mock contract: 144/144, zero failures.
- Request-detail state contract: 3/3 (loading, sanitized terminal API error/retry,
  and successfully fetched unknown ID).
- Version parity: `0.22.0-rc3` with Agent
  `frontend-agent-27c8a325-t0395-27c8a325-94843` and source fingerprint
  `ea0effefc8d467921a854d1d854e285da39371eacb7a8d8701e618ee7a83e384`.
- Supported teardown completed; `docker ps -aq` was empty after the run and the
  project containers/network were removed without changing source files.

This run is recorded from the command's terminal result; the contract target did
not emit a separate retained frontend-quality JSON artifact.

## Boundary

This is independent project-scoped QA on the available shared daemon. The daemon
was not initially empty and still contains unrelated shared volumes/networks, so
this evidence does not satisfy `HDNS-T0398` clean-target qualification. No
external egress-denial attestation, production acceptance, or GA claim is made.
