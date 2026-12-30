# Commit Grouping Notes For 0.22.0-rc1

Date: 2026-06-10

This file records how the dirty Slice 12-25 working tree was grouped into commits. The goal is meaningful history without rewriting product code.

## Commit Order

1. `chore(repo): ignore generated release and runtime artifacts`
2. `feat(observability): add ops metrics diagnostics alerts and acceptance automation`
3. `feat(agent): add service health probes and health-gated operations`
4. `feat(topology): add HA multi-site topology foundation`
5. `feat(dns): add TSIG-secured zone transfer and replication checks`
6. `feat(ha): harden TSIG custody replication SLOs and HA planning`
7. `feat(deploy): add production HA validation and rollout planning`
8. `feat(security): add auth hardening compliance and audit integrity`
9. `feat(security): add enterprise identity audit anchoring and backup encryption`
10. `feat(dnssec): add internal-zone DNSSEC foundation`
11. `feat(secure-dns): add secure DNS transport foundation`
12. `chore(release): add API contract fixtures and RC validation`
13. `docs(frontend): add frontend integration readiness audit`
14. `feat(frontend): integrate Admin Console with Manager API`
15. `chore(release): prepare 0.22.0-rc1 UAT release candidate`
16. `chore(release): verify slices 19 through 25 for rc1`

## Shared File Assignment Policy

Some files contain hunks from multiple slices and cannot be split cleanly without risking code corruption or losing the tested tree. They are committed whole with the most relevant slice and this note documents that choice.

- `Makefile`: assigned to the release/RC commit after all feature-specific scripts are present. It contains cross-slice smoke and validation targets.
- `services/manager-api/openapi/openapi.yaml`: assigned to the release/RC contract commit because it captures the consolidated API surface for many slices.
- `services/manager-api/internal/api/server.go`: assigned with observability because it wires cross-cutting routes, middleware, RBAC, metrics, and later API groups.
- `services/manager-api/internal/config/config.go`: assigned with observability/security-adjacent platform configuration where most cross-cutting defaults are introduced.
- `services/manager-api/internal/store/store.go`, `postgres.go`, and `seed.go`: assigned with observability or topology/deployment depending on file ownership because the interfaces aggregate many slice additions.
- `deploy/lab/docker-compose.yml`: assigned with frontend/release and HA commits according to dominant changes; HA-specific files under `deploy/lab/ha/` are committed with topology/TSIG.
- `docs/IMPLEMENTATION_CONTEXT.md`, `docs/IMPLEMENTATION_TASKS.md`, `docs/DECISIONS_NEEDED.md`, `docs/operations/06_Deployment_Runbook_and_Production_Checklists.md`, `deploy/lab/README.md`, and `scripts/airgap/README.md`: assigned to the release commit because they summarize accumulated slice status.
- Frontend route/component changes are assigned to the frontend integration commit, even where they include small display/version changes.

## Files Intentionally Left Uncommitted

Generated and local artifacts are intentionally left untracked/ignored:

- `.hexdns-airgap-bundles/`
- `.hexdns-airgap-work/`
- `.hexdns-rc-bundles/`
- `.hexdns-support/`
- `.hexdns-backups/`
- `.hexdns-lab/`
- `hexdns-console/node_modules/`
- `hexdns-console/dist/`
- `.DS_Store`
- `scripts/release/__pycache__/`

## Generated Files Ignored

`.gitignore` was updated to cover generated bundles, runtime work dirs, lab state, Python caches, local env files, logs, build outputs, dependency caches, and private key patterns. Frontend `.env.example` remains allowed for source control.
