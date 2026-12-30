# QA Handoff

Status date: 2026-08-01

HexDNS is ready for QA/UAT intake of the Codex-owned dev-complete scope, but it is not production-approved. The remaining gates are external validation, environment-specific production checks, and release sign-off.

## Current Branch State

- Branch: `main`
- Start commit for this cleanup run: `4cc51f01430a08f899d2be9205645fd7c5763150`
- Local branch state at intake: `main` was ahead of `origin/main` by one commit.
- Branch audit: local non-main branches and `origin/work/coding-dev` were already contained in `main`; no merge was required to make `main` current.

## QA Entry Points

| Area | Entry point |
|---|---|
| Release readiness | [../release/DEV_COMPLETE_STATUS.md](../release/DEV_COMPLETE_STATUS.md) |
| Release checklist | [../release/RELEASE_CHECKLIST.md](../release/RELEASE_CHECKLIST.md) |
| UAT guide | [../release/UAT_GUIDE.md](../release/UAT_GUIDE.md) |
| Operator quickstart | [../release/OPERATOR_QUICKSTART.md](../release/OPERATOR_QUICKSTART.md) |
| API contracts | [../api/README.md](../api/README.md) |
| Active execution index | [../planning/ACTIVE_EXECUTION_INDEX.md](../planning/ACTIVE_EXECUTION_INDEX.md) |
| Known limitations | [../release/KNOWN_LIMITATIONS.md](../release/KNOWN_LIMITATIONS.md) |

## Suggested Validation Order

1. Run static documentation and tracker checks.
2. Run contract and secret scans.
3. Run API contract smoke tests and Bruno public smoke tests.
4. Run authenticated Bruno smoke tests with environment-provided credentials.
5. Run Admin Console/API integration checks in the target QA environment.
6. Execute UAT guide scenarios and attach sanitized evidence under the release evidence tree.
7. Complete production-only gates before any production readiness claim.

## Commands

```sh
make docs-check
make tracker-check
make secret-scan
make contract-check-strict
make api-contract-smoke
make bruno-manager-public-smoke
```

Authenticated Bruno checks require runtime credentials:

```sh
BRUNO_MANAGER_USERNAME=... \
BRUNO_MANAGER_PASSWORD=... \
make bruno-manager-auth-smoke

BRUNO_HEXSHIELD_TOKEN=... \
make bruno-hexshield-smoke
```

## External Gates

These gates remain outside Codex-owned completion:

- QA/UAT execution in the intended environment.
- Production infrastructure validation for DNS, TLS, identity, backups, restore, monitoring, and alert routing.
- Air-gapped install and upgrade rehearsal on production-like hosts.
- Security, compliance, and operational sign-off.
- Release owner approval against the checklist.

## Evidence Rules

- Store sanitized release evidence under `docs/release/evidence/`.
- Do not commit raw credentials, bearer tokens, API token values, private keys, support bundles, or unredacted logs.
- Keep local Bruno reports in `.bruno-reports/`; it is intentionally ignored by Git.
