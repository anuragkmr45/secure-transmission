# ACME DNS-01 Transition Timestamp Advance Guard Evidence

Status: current-source evidence

Truth classification: IMPLEMENTED_NOT_RUNTIME_VERIFIED

Related tasks: HDNS-B0018, HDNS-S005

Source commit: 43ad34261ab99a2dffc1ffa32dd6970080623ee5

Reviewed source file hashes:

- `services/manager-api/internal/store/acme_dns01_intent.go`: `8378a80a385d56ee039f0fb19febf71468ef4cfa527fa1799f0f2935a3282291`
- `services/manager-api/internal/store/acme_dns01_intent_test.go`: `190918a5507db67e953b976817542a98a4586adfa6bfafcc876e14fe766ddbb9`
- `services/manager-api/internal/store/node_delivery_test.go`: `11c0a88aafb3b78df13340cc33c2a8e3bf188345e26ae89fb8f6899237f1b27d`
- `services/manager-api/internal/api/acme_dns01_test.go`: `d168fb3238c44bbe915178b7c83137e40837aa0b52ea13b8fae245661b439414`
- `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`: `f96437f071c7589a9c8eb6f129cde4b80e4433ce96a7206cd8562c73f8eca76a`

## Summary

ACME DNS-01 retained intent transitions now reject backward `updatedAt` advances before mutating retained state or writing audit evidence. Desired, queued, Agent-acknowledged, observation-pending, observed, expired, cleanup-requested, cleanup-delivered, and cleaned transitions all require the transition timestamp to be at or after the retained row's existing `updatedAt`.

Desired-state compilation now uses its passed transition timestamp consistently and applies the same monotonic advance guard before marking present or cleanup intents desired. This prevents corrupt retained rows with future `updatedAt` proof from being rewritten backward into apparently valid Agent-fenced publication or cleanup progress.

The HexShield integration candidate is repinned to source commit `43ad34261ab99a2dffc1ffa32dd6970080623ee5` because `services/manager-api/internal/store/acme_dns01_intent.go` is reviewed candidate material.

This is bounded Manager store/API source-test and candidate-pin hardening only. Production DNS/VIP behavior, production independent observer evidence, production PostgreSQL/PowerDNS proof, clean-target HDNS-T0398, external acceptance, UAT, release, and GA remain open.

## Expected-Red Proof

Command:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentTransitionsRejectBackwardUpdatedAt -count=1 -v
```

Result before implementation:

- The focused regression failed for desired, queued, Agent-acknowledged, observation-pending, observed, expired, cleanup-requested, cleanup-delivered, and cleaned transitions because each path accepted or advanced a retained row whose existing `updatedAt` was later than the new transition timestamp.

## Verification

Commands passed after implementation:

```sh
docker run --rm -v "$PWD":/workspace -w /workspace golang:1.22-alpine gofmt -w services/manager-api/internal/store/acme_dns01_intent.go services/manager-api/internal/store/acme_dns01_intent_test.go
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run TestACMEDNS01ChallengeIntentTransitionsRejectBackwardUpdatedAt -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -run 'TestACMEDNS01ChallengeIntent(Mark|Requested|Expired|Cleanup|Transitions|Observed|Compile)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'TestACMEDNS01.*(Status|Intent|Cleanup|Propagation|Check)' -count=1 -v
docker run --rm -v "$PWD":/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/store -count=1
make test-manager
make fmt-check
make secret-scan
git diff --check
python3 scripts/quality/validate_tracker.py
python3 scripts/quality/update_active_execution_index.py --validate-only
python3 scripts/quality/check_hexshield_contract_candidate.py
```

`make contract-check-strict` and the standalone HexShield candidate checker failed before manifest repin with the expected stale `hexdns_commit_sha` diagnostic for `services/manager-api/internal/store/acme_dns01_intent.go`. After repinning `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json`, the standalone candidate checker passed with manifest SHA-256 `f96437f071c7589a9c8eb6f129cde4b80e4433ce96a7206cd8562c73f8eca76a`.

Cleanup audit before the source commit found no transient repo cache artifacts, no containers, no volumes, and only shared/default Docker networks: `backend_default`, `bridge`, `darshan-server_default`, `host`, `kind`, and `none`.
