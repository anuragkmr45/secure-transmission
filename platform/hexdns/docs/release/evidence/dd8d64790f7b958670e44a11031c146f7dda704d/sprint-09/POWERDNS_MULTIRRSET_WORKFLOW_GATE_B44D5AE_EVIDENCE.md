# PowerDNS multi-RRset workflow eligibility gate

## Result

At committed source `b44d5ae`, the Manager rejects a workflow change request
that contains more than one distinct RRset in the same zone before approval
submission or execution can start. The response is deterministic
`409 DNS_MULTIRRSET_ATOMICITY_UNPROVEN`, an audit failure is appended, and no
provider mutation or provider-mutation ledger attempt is created. A request
that updates multiple values within one RRset remains eligible and retains the
existing sibling-preservation behavior.

## Evidence

Evidence:

- `services/manager-api/internal/api/server.go:1172-1181` rejects the
  unproven class at submission before the request can become approved.
- `services/manager-api/internal/api/server.go:1500-1511` repeats the gate at
  execution for legacy or already-approved requests, before desired-state
  dispatch and before `RecordExecutionStart`.
- `services/manager-api/internal/api/server.go:2575-2639` derives normalized
  zone/RRset identities and treats only distinct RRsets in one zone as
  consistency-required multi-RRset work.
- `services/manager-api/internal/api/server_test.go:1153-1191` proves a
  two-RRset request receives the deterministic conflict, emits a failure audit,
  and creates no new Manager records.
- `services/manager-api/internal/api/rrset_preservation_test.go:389-418`
  continues to prove that multiple values in one RRset preserve all siblings.

## Verification

Evidence:

- Dockerized focused API tests passed for the new rejection and existing
  same-RRset sibling-preservation cases.
- `make test-manager` passed all Manager packages.
- `git diff --check` passed.

## Scope and remaining work

This is a fail-closed eligibility gate, not proof of serving-side atomicity. It
does not implement a transactional PowerDNS/PostgreSQL multi-RRset writer,
failure injection at every operation/commit/response/connection boundary,
Agent-only writer fencing, independent authoritative observation, forward
recovery, failover/PITR, production UAT, clean-target ARM64 qualification,
release provenance, or GA readiness. Those remain required before the gate can
be relaxed.
