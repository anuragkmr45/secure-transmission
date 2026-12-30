# Test Evidence For Slices 19-25

Date: 2026-06-10
Version: 0.22.0-rc1

## Summary

The strongest practical suite was run through `make rc-validate`, and it completed successfully. Additional compose config checks, `git diff --check`, standalone `frontend-api-smoke`, and final cleanup checks were run.

## Commands Run

| Command | Result | Evidence / Excerpt |
|---|---:|---|
| `pwd` | PASS | `/Users/anuragkumar/Desktop/airgap_dns` |
| `git status --short` | PASS with dirty tree | Many modified/untracked Slice 12-25 files listed |
| `git branch --show-current` | PASS | `main` |
| `git log --oneline -n 15` | PASS | 7 commits, latest `de9a88b chore(airgap): add offline installer bundle hardening foundation` |
| `git tag --list 'slice-*' --sort=creatordate` | PASS | No slice tags |
| `git status --short -- hexdns-console` | PASS with dirty frontend | Dirty from Slice 24 integration files; no audit edits made |
| `cat VERSION` | PASS | `0.22.0-rc1` |
| `find docs/adr -maxdepth 1 -type f \| sort` | PASS | ADRs 0001-0019 present |
| `find docs/operations -maxdepth 1 -type f \| sort` | PASS | Operations docs present |
| `find docs/release -maxdepth 2 -type f \| sort` | PASS | Release docs and API fixtures present |
| `find docs/frontend -maxdepth 1 -type f \| sort` | PASS | Four Slice 23 docs present |
| `find services/manager-api/migrations -maxdepth 1 -type f \| sort` | PASS | Migrations 001-018 present |
| `make -n rc-validate` | PASS | Prints `scripts/release/rc-validate.sh` |
| `docker compose -f deploy/lab/docker-compose.yml config` | PASS | Default compose config parsed |
| `docker compose -f deploy/lab/docker-compose.yml --profile manager config` | PASS | Manager compose profile parsed |
| `docker compose -f deploy/lab/docker-compose.yml --profile ha config` | PASS | HA compose profile parsed |
| `make rc-validate` | PASS | `rc-validate: PASS full RC validation complete` |
| `make frontend-api-smoke` | PASS after escalation | Initial sandboxed failure; escalated rerun passed |
| `git diff --check` | PASS | Exit 0 |
| `make lab-down` | PASS | Compose lab removed |
| `docker compose ... ps` | PASS | No lab services running after cleanup |
| `docker ps --format '{{.Names}}'` | PASS | No running containers listed |

## `make rc-validate` Evidence

`make rc-validate` completed with:

```text
rc-validate: PASS full RC validation complete
```

It included these notable PASS results:

- `api-contract-smoke`: `openapi=0.22.0-rc1 fixtures=verified`
- `make fmt`: PASS
- `make test`: PASS for Manager and Agent
- `make lint`: PASS for Manager and Agent
- `make build-manager build-agent`: PASS
- `frontend-build`: PASS
- `frontend-lint`: PASS with warnings only
- `airgap-bundle-smoke`: PASS
- `offline-bundle`: PASS
- `verify-offline-bundle`: PASS
- `rc-bundle`: PASS at `.hexdns-rc-bundles/hexdns-airgap-0.22.0-rc1`
- `lab-dns-smoke`: PASS; external recursion REFUSED
- `lab-workflow-smoke`: PASS; workflow-created record resolved
- `lab-rollback-smoke`: PASS; provider deletion proof after rollback
- `lab-agent-smoke`: PASS
- `lab-agent-secure-smoke`: PASS with cert fingerprint and signed desired state
- `lab-service-health-smoke`: PASS with reload skipped and DNS probes passed
- `lab-secure-dns-smoke`: PASS with classic DNS and documented planned/unsupported secure transports
- `backup-smoke`: PASS
- `restore-plan-smoke`: PASS; restore execution blocked by default
- `support-bundle-smoke`: PASS; support bundle created and sanitized
- `metrics-smoke`: PASS
- `observability-smoke`: PASS
- `acceptance-smoke`: PASS
- `lab-acceptance-smoke`: PASS
- `installer-acceptance-smoke`: PASS
- `security-hardening-smoke`: PASS
- `audit-integrity-smoke`: PASS
- `compliance-smoke`: PASS
- `identity-smoke`: PASS
- `audit-anchor-smoke`: PASS with export/anchor hashes
- `encrypted-backup-smoke`: PASS
- `lab-ha-smoke`: PASS
- `lab-zone-replication-smoke`: PASS; transfer-based replication proof
- `lab-tsig-transfer-smoke`: PASS; correct TSIG transfer and no-key/wrong-key refused exposure
- `lab-failover-smoke`: PASS; secondary path answered after hidden primary stopped
- `lab-ixfr-smoke`: PASS; `IXFR_PROVEN`
- `lab-dnssec-smoke`: PASS with `status=not_signed`
- `lab-production-ha-validation-smoke`: PASS
- `lab-deployment-plan-smoke`: PASS; topology apply blocked by default
- `lab-ha-runbook-smoke`: PASS
- `installer-ha-plan-smoke`: PASS
- `installer-ha-upgrade-plan-smoke`: PASS
- `installer-ha-rollback-plan-smoke`: PASS
- `installer-ha-acceptance-smoke`: PASS
- `fullstack-smoke`: PASS
- `rc-demo-smoke`: PASS
- `secret-scan`: PASS
- `bundle-secret-scan`: PASS
- `support-secret-scan`: skipped because no local `.hexdns-support` directory existed

## Frontend Evidence

`frontend-lint` exited successfully with warnings only:

```text
react-refresh/only-export-components warnings in UI/API files
0 errors
```

`fullstack-smoke` authenticated against the Manager API and checked:

- `/api/v1/auth/me`
- `/api/v1/ops/status`
- `/api/v1/zones`
- `/api/v1/records/search`
- `/api/v1/nodes`
- `/api/v1/topology`
- `/api/v1/change-requests`

It then built the frontend in API mode:

```text
VITE_HEXDNS_API_MODE=api
VITE_HEXDNS_USE_MOCKS=false
fullstack-smoke: PASS
```

Standalone `make frontend-api-smoke` initially failed from the sandbox:

```text
curl: (7) Failed to connect to 127.0.0.1 port 18080
```

After confirming the Manager profile was running and rerunning the command with escalation, it passed:

```text
frontend-api-smoke: PASS
```

It skipped authenticated endpoint checks because `HEXDNS_SMOKE_TOKEN` was not set. The authenticated coverage is provided by `fullstack-smoke`.

## DNS And HA Evidence

Classic DNS:

```text
repo.corp.internal. -> 10.20.4.11
git.corp.internal. -> 10.20.4.12
example.com -> REFUSED
```

Zone transfer:

```text
initial AXFR serial matched at 2026060703
primary update slice15-transfer-... replicated to secondary with SOA serial 2026060704
replication proof is transfer-based
```

TSIG:

```text
correct TSIG transfer populated secondary repo.corp.internal. -> 10.20.4.11
no-key AXFR did not expose zone records
wrong-key AXFR did not expose zone records
```

IXFR:

```text
IXFR_PROVEN primary answered an IXFR-style request for corp.internal. at serial 2026060704
```

DNSSEC:

```text
DNSSEC validation status=not_signed provider=powerdns supported=True
```

Secure DNS:

```text
classic_dns=ok external_refused_or_blocked=ok dot=planned doh=planned doq=DOQ_UNSUPPORTED_DOCUMENTED
```

## Security And Redaction Evidence

- `secret-scan`: PASS, no high-confidence secrets.
- `bundle-secret-scan`: PASS, no high-confidence secrets in generated offline bundle.
- `support-bundle-smoke`: PASS, support bundle created and sanitized.
- `support-secret-scan`: NOT_RUN/SKIPPED, no local `.hexdns-support` directory present.
- `audit-anchor-smoke`: PASS, export and anchor hashes generated.
- `encrypted-backup-smoke`: PASS, encrypted backup created.

## Final Docker State

After `make lab-down`:

```text
docker compose ... ps -> no services
docker ps --format '{{.Names}}' -> no running containers
```

## Skipped Or Environment-Qualified Items

- `support-secret-scan` skipped by design because no local support bundle directory existed.
- First `frontend-api-smoke` attempt failed due sandbox inability to reach Docker-published localhost ports. Escalated rerun passed.
- Secure DNS DoT/DoH and DNSSEC signing were not live-proven; their smokes honestly report planned/not-signed states.
