---
title: Current-head regression and security evidence at 0ab6903
status: Review
owner_role: QA Lead
---

# Current-head regression and security evidence at `0ab6903`

## Evidence

The supported Docker-first sequence ran at committed source
`0ab6903062af13c5d423b1a5836f4e5686d97ac6`:

```text
make lab-up
make test-regression
make lab-down
make test-security
make lab-down
```

The regression gate passed Manager and Agent Go suites, API fixtures, the DNS
data-path/provider smoke, governed workflow smoke, secure-Agent smoke,
service-health restart/idempotency smoke, two-site HA DNS smoke, and scheduler
QA `61/61` across `41` migrations. The retained scheduler evidence is
`.hexdns-airgap-work/workflow-schedule-qa-evidence/t0370-0ab69030-1784427695-99210.json`
with SHA-256
`7d2a28264e1915d76c7af4de278c6656faa1ae2dbe4d13c2399956745a4f4133`.

The security gate passed log redaction, isolated security hardening,
append-only audit integrity, compliance, identity, and high-confidence secret
scan checks. The supported cleanup removed the lab containers and network after
each phase; `docker ps -aq` was empty after the final teardown.

## Boundary

This is current-head Docker-first lab/regression evidence. It includes the
documented `linux/arm64` host run with amd64 Unbound emulation where the lab
image requires it. It does not prove production PKI or certificate lifecycle,
Agent-only writer fencing, independent DNS observation, database failover/PITR,
role-based UAT, or `HDNS-T0398` clean-target ARM64 qualification.
