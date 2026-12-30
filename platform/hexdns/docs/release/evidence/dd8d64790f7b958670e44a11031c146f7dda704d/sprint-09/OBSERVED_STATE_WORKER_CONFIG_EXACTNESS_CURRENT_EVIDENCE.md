---
title: Current observed-state worker configuration exactness evidence
status: current-source implementation evidence
source_sha: 0aaca303a35752e2a64f497686a3d31ce362b8cf
scope: Manager observed-state worker target and watch configuration validation
owner_role: DNS Engineer
last_reviewed_sha: 0aaca303a35752e2a64f497686a3d31ce362b8cf
last_reviewed_date: 2026-07-31
related_requirements: GA-DNS-004;NFR-MAT-005
related_adrs: ADR-0028
---

# Current Observed-State Worker Configuration Exactness Evidence

## Result

Current source makes the Manager observed-state worker fail closed before DNS
probing or artifact recording when observer configuration is ambiguous or
malformed.

The worker target parser now rejects missing source, role, server or protocol,
non-numeric ports, and ports outside `1..65535`. Runtime normalization rejects
duplicate observation-source labels, missing roles, missing source/server
identity, invalid protocols, and negative or oversized direct-config ports.
Direct in-process target config can still omit port `0` to use DNS default port
`53`.

The watch-set parser now rejects configured watches with missing zone ID, zone
name, FQDN or record type before any worker starts for that watch.

## Material Paths

- `services/manager-api/internal/api/observed_state_worker.go`
  SHA-256 `580e5df19eef7f30f952f6a9483eacf3973b50a8dcfcf51d401033950e2a1190`
- `services/manager-api/internal/api/observed_state_worker_test.go`
  SHA-256 `53a6942b6cf3e938ccc0c80be9bede24ec9fae3e0ceba9d2ca4b8f0e917569b5`

Re-reviewed at source `0aaca303a35752e2a64f497686a3d31ce362b8cf`
after worker DNS identity normalization moved to the shared canonicalizer.

## Verification

Focused Dockerized checks passed:

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(ObservedStateWorker|ParseObservedState)' -count=1
```

Adjacent Dockerized API/config checks passed:

```text
docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/api/observed_state_worker.go internal/api/observed_state_worker_test.go && go test ./internal/api ./internal/config -run "Test(ObservedStateWorker|ParseObservedState|LoadObservedStateWorker)" -count=1'
```

Subsystem gate passed:

```text
make test-manager
```

Post-sync gates passed after evidence, tracker, and active-index refresh:

```text
make docs-check
make fmt-check
git diff --check
python3 scripts/quality/update_active_execution_index.py --validate-only
make secret-scan
make contract-check-strict
make tracker-check
```

## Scope Limits

This is bounded HDNS-CODEX-M2 Manager observed-state worker source-test
evidence only. It does not prove production observer infrastructure, production
DNS/VIP convergence, production PostgreSQL/PowerDNS behavior, clean-target
`HDNS-T0398`, independent UAT, release, or GA readiness.
