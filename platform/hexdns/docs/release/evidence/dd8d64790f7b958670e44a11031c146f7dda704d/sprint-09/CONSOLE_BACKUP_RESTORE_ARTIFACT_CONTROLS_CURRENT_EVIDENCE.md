# Console Backup/Restore Artifact Controls Evidence

- Source commit: `31cdf621ee84bb426f313d2b5a34afcc764590f6`
- Scope: HDNS-CODEX-M3 Console, BFF, identity, and operator workflows.

## Implemented

- Console `/backup-dr` and `/backups` API-mode restore-plan views now render Manager `requiredPostRestoreControls` alongside satisfied and missing destructive restore proofs.
- Console backup/support artifact controls now build same-origin Manager download endpoints instead of rendering or copying synthetic local filesystem paths in API mode.
- Backup verification requests encode Manager backup identifiers before posting.
- API-mode aggregate contract coverage now asserts Manager artifact links, absence of `/var/lib/hexdns` path disclosure, and restore post-control visibility from `/api/v1/restores/plan`.

## Verification

- `cd hexdns-console && bun test src/lib/backup-workflow.test.ts src/lib/api-token-workflow.test.ts src/lib/dnssec-workflow.test.ts src/lib/api/client.test.ts src/lib/api/config.test.ts` passed.
- `make fmt-check` passed.
- `git diff --check` passed.
- `make secret-scan` passed.
- `make contract-check-strict` passed.

## Blocked Local Gates

- `cd hexdns-console && bunx tsc --noEmit` remains blocked by the existing missing `vite/client` type dependency in local `node_modules`.
- `cd hexdns-console && bunx playwright test e2e/specs/aggregate-permission-fetch-contract.spec.ts` remains blocked by missing local `@playwright/test`.

## Remaining External Gates

- Production backup custody, destructive isolated restore execution, PostgreSQL/WAL PITR restore, post-restore Manager/PowerDNS reconciliation, clean-target HDNS-T0398, browser UAT, external acceptance, release and GA remain open.
