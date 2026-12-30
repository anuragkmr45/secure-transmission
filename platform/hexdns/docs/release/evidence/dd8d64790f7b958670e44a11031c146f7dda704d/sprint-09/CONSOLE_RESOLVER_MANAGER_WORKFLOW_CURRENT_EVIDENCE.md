# Console Resolver Manager Workflow Current Evidence

Date: 2026-08-01T01:46:18+05:30

Source commit: `5e2db442ef69aa8d4d2a6b923ff6404c07e6a100`

## Scope

Bounded HDNS-CODEX-M3 console/operator workflow readiness.

The Resolver route no longer treats API mode as unavailable after Manager topology resolver-pool endpoints exist. API mode now reads `GET /api/v1/topology/resolver-pools`, maps Manager resolver-pool fields, renders pool/member/auth-server/trusted-CIDR/strict-airgap inventory, supports refresh, and creates resolver pools through `POST /api/v1/topology/resolver-pools` with the existing idempotent BFF mutation helper.

Mock mode keeps the original browser-only training walkthrough.

## Regression

Focused resolver form helper regression:

```sh
cd hexdns-console && bun test src/lib/resolver-pools.test.ts
```

Result: 3/3 passed.

Adjacent lightweight console unit subset:

```sh
cd hexdns-console && bun test src/lib/mfa-workflow.test.ts src/lib/error-page.test.ts src/lib/api/client.test.ts src/lib/api/config.test.ts src/lib/resolver-pools.test.ts
```

Result: 40/40 passed.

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
edbdc21fd1dc5420d7a10c7675685da3460531c95a71971c95202abd80f2a047  hexdns-console/src/lib/api/queries.ts
f71a469d96167a01e360a7b8d42260c91271b419ffb30db563ac6d4aecbca1c0  hexdns-console/src/lib/resolver-pools.ts
cc6aaaf091cee827618a33ca623388ebb14ffb1c33b63ade41879e13af5ea7d2  hexdns-console/src/lib/resolver-pools.test.ts
d66ceb8b46e2247e1df8ae78ec4ad5721b6429307dfda60d5609ddc22e528dbf  hexdns-console/src/routes/_app.resolver.tsx
```

## Non-Claims

This is bounded console workflow wiring to the existing Manager resolver-pool topology API. It does not prove production Unbound reload, live resolver convergence, DNS query-path behavior, production identity-provider acceptance, clean-target HDNS-T0398, browser UAT, external acceptance, release, production, or GA readiness.
