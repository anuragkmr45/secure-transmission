# Console Node Delivery Disposition Workflow Current Evidence

Date: 2026-08-01T02:01:28+05:30

Source commit: `a74b9e5ba33eeec40e72bc60c536b3063837b3da`

## Scope

Bounded HDNS-CODEX-M3 console/operator workflow readiness.

The Node Detail API-mode route now exposes the existing Manager desired-state delivery inventory and dead-letter disposition contracts. The route reads `GET /api/v1/nodes/{id}/desired-state-deliveries`, supports the Manager status filter, renders only sanitized task metadata, and never displays claim tokens or token hashes.

Operators with `nodes:desired_state` can submit audited `retry` or `supersede` dispositions for dead-lettered tasks through `POST /api/v1/nodes/{id}/desired-state-deliveries/{taskId}/disposition`. The action uses the BFF same-origin API path, sends an idempotency key, requires a 10-to-512-character operator reason, and refreshes delivery, health, and apply-history queries after success.

The route still avoids inventing drain, per-node diagnostics, offline upgrade, administrator certificate rotation, or certificate-overlap revocation UI. Certificate overlap revocation requires a previous Agent certificate fingerprint, and current node inventory exposes only the active fingerprint.

## Regression

Focused delivery-disposition form helper regression:

```sh
cd hexdns-console && bun test src/lib/node-deliveries.test.ts
```

Result: 3/3 passed.

Adjacent lightweight console API and node-delivery subset:

```sh
cd hexdns-console && bun test src/lib/node-deliveries.test.ts src/lib/resolver-pools.test.ts src/lib/api/client.test.ts src/lib/api/config.test.ts
```

Result: 39/39 passed.

Full local `bun test` attempt:

```sh
cd hexdns-console && bun test
```

Result: blocked by existing checkout/tooling gaps before a useful all-console verdict. Bun's `node:test` compatibility lacks nested tests and `context.mock`; `pg`, `@playwright/test`, and built `dist/server/server.js` were absent in this workspace.

Console lint:

```sh
cd hexdns-console && bun run lint
```

Result: blocked because `eslint` is not installed in this workspace.

Frontend typecheck:

```sh
cd hexdns-console && bunx tsc --noEmit
```

Result: not executed to type analysis. The checkout has no `hexdns-console/node_modules`, so TypeScript could not resolve `vite/client` from the configured type libraries.

Repository gates before evidence sync:

```sh
git diff --check
make fmt-check
make secret-scan
make contract-check-strict
```

Result: all passed.

## Source Hashes

```text
3ccdda9410df3fcd16fd76f528024d70201c64f1176447d34d34cb305ac09f0a  hexdns-console/src/lib/api/queries.ts
2122c686ecc74071478ff8756c17bf868485a3e5fc235512ec49526910c069ed  hexdns-console/src/routes/_app.nodes.$id.tsx
5bc30f5cb9c755a65fda28aaf5e9c216346e7a3a0f2c15702f8f93b895c6b17e  hexdns-console/src/lib/node-deliveries.ts
4b0e7bc0c0a1257d7ba38822458f5b278fb53ca8ca713e08b9906ffccbc90d49  hexdns-console/src/lib/node-deliveries.test.ts
```

## Non-Claims

This is bounded console workflow wiring to existing Manager node-delivery APIs. It does not prove Agent delivery success, prior non-activation, live traffic drain, per-node diagnostics, offline upgrade, administrator certificate rotation, certificate-overlap inventory, production node UAT, clean-target HDNS-T0398, external acceptance, release, production, or GA readiness.
