---
title: Desired-state site binding
status: bounded-current-source-evidence
scope: Manager and Agent desired-state envelope site binding
owner_role: Security Engineer
related_tasks: [HDNS-B0013]
---

# Desired-state Site Binding

## Scope

This change binds the Manager-issued desired-state `site` to the enrolled
node's inventory site before canonical signing. The Agent fails closed when a
signed desired-state payload is missing a site or does not match the Agent's
local configured site.

It does not prove live production key custody, HSM/KMS integration, key
rotation rollout, revocation distribution, CA rollover, multi-replica trust
continuity, independent UAT, or production release readiness.

## Implementation

- `services/manager-api/internal/api/node.go` loads the target node during
  desired-state preparation and stamps the node inventory `Site` into the
  desired state before canonical signing.
- Caller-supplied desired-state `site` is no longer authoritative for newly
  issued Manager desired-state envelopes.
- `services/agent/internal/enrollment/enrollment.go` already decodes `site`.
- `services/agent/cmd/hexdns-agent/main.go` rejects signed desired state when
  `site` is absent or differs from the local Agent `site`.
- `services/manager-api/openapi/openapi.yaml` documents `site` as
  Manager-issued read-only signed-envelope metadata.

## Verification

```text
docker run --rm -v "$PWD/services/manager-api:/app" -w /app golang:1.24.6 go test ./internal/api -run 'Test(DesiredStateGenerationIsMonotonicPerNodeAndSignatureBound|DesiredStateSiteIsManagerIssued|SignedDesiredStateApplyResultRequiresVerifiedSignatureStatus)' -count=1
docker run --rm -v "$PWD/services/agent:/app" -w /app golang:1.24.6 go test ./cmd/hexdns-agent -run 'TestVerifyDesiredStateZoneDeliveryFencesRequireSignedExpiringPrimaryScope' -count=1
make test-manager
make test-agent
make contract-check-strict
make docs-check
make tracker-check
make fmt-check
make secret-scan
git diff --check
```

All listed checks passed for the current worktree. Focused Manager coverage
verifies issued and claimed envelopes carry the node inventory site, proves a
request body cannot override the signed site, and proves tampering the site
invalidates signature verification. Focused Agent coverage verifies missing
and mismatched signed-site payloads are rejected before signature acceptance.

## Remaining Gaps

`HDNS-B0013` remains **In Progress**. This is bounded source and test evidence
only. Live production mTLS/reconnect proof, signing-key custody and rotation
drills, revocation distribution, CA rollover, workload-certificate lifecycle,
multi-replica continuity, independent QA/UAT, production proof, release, and
GA remain open.
