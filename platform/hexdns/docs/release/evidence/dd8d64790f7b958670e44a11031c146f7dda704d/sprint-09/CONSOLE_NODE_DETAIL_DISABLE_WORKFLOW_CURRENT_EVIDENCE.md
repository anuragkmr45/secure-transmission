# Console Node Detail Disable Workflow Current Evidence

Date: 2026-08-01T01:52:20+05:30

Source commit: `73b90b172a0125bcb6f7f1dc5ce57b9853ca0bdb`

## Scope

Bounded HDNS-CODEX-M3 console/operator workflow readiness.

The Node Detail API-mode route now exposes the existing Manager `POST /api/v1/nodes/{id}/disable` operation to operators with `nodes:disable`. The action uses the BFF same-origin API path, sends an idempotency key, requires the node hostname confirmation phrase, and refreshes both node list and node detail caches after success.

The route still avoids inventing drain, per-node diagnostics, offline upgrade, administrator certificate rotation, or certificate-overlap revocation UI. Certificate overlap revocation requires a previous Agent certificate fingerprint, and current node inventory exposes only the active fingerprint.

## Regression

Adjacent lightweight console API-client subset:

```sh
cd hexdns-console && bun test src/lib/api/client.test.ts src/lib/api/config.test.ts
```

Result: 33/33 passed.

Repository gates:

```sh
git diff --check
make fmt-check
make secret-scan
make contract-check-strict
```

Result: all passed.

Frontend typecheck:

```sh
cd hexdns-console && bunx tsc --noEmit
```

Result: not executed to type analysis. The checkout has no `hexdns-console/node_modules`, so TypeScript could not resolve `vite/client` from the configured type libraries.

## Source Hashes

```text
a48dd3ad2ef663247f945bdac4864affe3766385f616aa6c2787de3cd6374d09  hexdns-console/src/routes/_app.nodes.$id.tsx
```

## Non-Claims

This is bounded console workflow wiring to the existing Manager node-disable API. It does not implement live traffic drain, per-node diagnostics, offline upgrade, administrator certificate rotation, certificate-overlap inventory, production node UAT, clean-target HDNS-T0398, external acceptance, release, production, or GA readiness.
