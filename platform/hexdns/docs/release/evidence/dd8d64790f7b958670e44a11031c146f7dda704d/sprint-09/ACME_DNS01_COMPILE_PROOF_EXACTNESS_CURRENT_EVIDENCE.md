---
title: ACME DNS-01 compile proof exactness evidence
status: current-source evidence
truth_classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED
related_tasks: [HDNS-B0018, HDNS-S005]
---

# ACME DNS-01 Compile Proof Exactness Evidence

Source commit: `bfc40d8c0ab91fe0d68c0147788577c45f008a94`

## Summary

Manager ACME DNS-01 desired-state compile normalization now requires exact
challenge FQDN, TXT value fingerprint and TXT value inputs. Direct
SeedStore/PostgresStore compile paths reject padded proof fields before
retained intent mutation, audit write or desired-state generation.

## Reviewed File Hashes

| Path | SHA-256 |
| --- | --- |
| `services/manager-api/internal/store/acme_dns01_intent.go` | `b82d3cfb5066db1be2103fc58dea15b2a34a9df6ab06d6525887c6c04263952c` |
| `services/manager-api/internal/store/acme_dns01_intent_test.go` | `02f0cfdcb578b30130997ea7f81337e8ee91ad933e523a1dc195cbd2d3efdd98` |
| `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` | `b520d3aad9b0c2d3f853c38299bd44d9af34ce75d9f76a61ab93440fa00029e1` |

## Verification

Expected-red before the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentCompileDesiredStateRejectsPaddedProofFields -count=1 -v` failed because padded challenge FQDN, padded value fingerprint and padded TXT value inputs were accepted, mutating desired state and retained intent status.

Passed after the fix:

- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(CompileDesiredStateRejectsPaddedProofFields|CompileDesiredStateMergesTXTValuesAndMarksDesired|CompileCleanupDesiredStateRemovesOnlyTargetValue|RequestedListRejectsCorruptPublicationProof|CleanupRequestedListRejectsCorruptPublicationProof)' -count=1 -v`
- `docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01(Present|Status|Cleanup)' -count=1`
- `make test-manager`
- `make fmt-check`
- `make secret-scan`
- `git diff --check`
- `python3 scripts/quality/validate_tracker.py`
- `python3 scripts/quality/update_active_execution_index.py --validate-only`
- `make contract-check-strict`

`make contract-check-strict` failed before the HexShield manifest repin with
the expected stale-candidate diagnostic for
`services/manager-api/internal/store/acme_dns01_intent.go`. After
`evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` was repinned
to source commit `bfc40d8c0ab91fe0d68c0147788577c45f008a94`, the strict
contract gate passed.

## Cleanup

Cleanup audit found no transient repo cache artifacts, no containers and no
Docker volumes before the source commit.

## Remaining Gates

This is bounded HDNS-B0018/S005 Manager store source-test and HexShield
candidate-pin hardening only. It does not prove production DNS/VIP behavior,
production independent observer evidence, production PostgreSQL/PowerDNS proof,
clean-target `HDNS-T0398`, external acceptance, UAT, release, production, or GA
readiness. `HDNS-B0018` and `HDNS-S005` remain In Progress.
