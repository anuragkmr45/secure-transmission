---
title: Topology observer permission current evidence
status: current-worktree evidence
scope: Manager topology observed-state and replication-check ingestion authorization
owner_role: Security Engineer
reviewed_date: 2026-07-25
---

# Topology Observer Permission Current Evidence

## Scope

This evidence covers the public Manager routes that ingest independent DNS
observation evidence or record bounded replication checks:

- `POST /api/v1/zones/{id}/observed-state`
- `POST /api/v1/zones/{id}/replication-status/check`
- `POST /api/v1/topology/replication/check`

## Implemented Behavior

- `topology:observe` is now a first-class RBAC permission.
- DNS Admin receives `topology:observe`; `topology:write` no longer grants the
  observed-state or replication-check ingestion routes by itself.
- Machine API tokens owned by a DNS Admin can be scoped only to
  `topology:observe` and still submit observed-state evidence or run replication
  checks.
- Machine API tokens scoped only to `topology:write` receive generic `403`
  denial before observed-state evidence or replication status is stored.
- Read-only topology and observed-state inventory routes remain under
  `topology:read`.
- Topology configuration, topology apply, replication-policy mutation, TSIG
  mutation, and failover-event routes remain on their existing human-principal
  and mutation permissions.
- The console replication-check action now keys off `topology:observe` instead
  of `topology:write`.

## Verification

Focused Dockerized Go verification passed:

```text
docker run --rm -v "$PWD":/work -w /work/services/manager-api golang:1.22-alpine sh -c 'gofmt -w internal/rbac/rbac.go internal/rbac/rbac_test.go internal/api/server.go internal/api/topology_test.go && go test ./internal/rbac ./internal/api -run "Test(DNSAdminCanManageDNSAndApply|APITokenScopesRestrictRolePermissions|EffectivePermissionsSeparateRoleGrantsFromCredentialScopes|AllPermissionsIncludesPlatformAdminOnlyGrants|TopologyObservedStatePersistsIndependentArtifact|TopologyObserverPermissionAllowsScopedAPIToken|TopologyWriteOnlyAPITokenCannotRecordObservedEvidence|TopologyOperationalMutationsRejectUnsupportedQueryBeforeMutation|ZoneReplicationCheckRejectsDuplicateJSONBeforeStatusStorage)" -count=1 -v'
```

The focused tests prove the authorization split, machine-token scoped allowance,
write-only denial before state change, and existing query/duplicate-body
mutation guards.

## Remaining Gaps

This is bounded authorization and contract evidence only. It does not prove a
production independent observer, production authoritative VIP behavior,
production PostgreSQL/PowerDNS operation, clean-target HDNS-T0398, UAT, release,
or GA.
