# Console DNSSEC Apply Workflow Evidence

Source commit: `e7431115e13e88ab49dd3a0fcc9ea845b97d22d0`

## Scope

This HDNS-CODEX-M3 slice wires the Console DNSSEC API-mode route to the existing Manager DNSSEC provider apply contracts. Operators with `dns:apply` can now request DNSSEC enablement or disablement for the selected zone through the same-origin BFF path, with idempotency keys, confirmation text, status/ops query refresh, and page-visible failure text when Manager returns a gated or unsupported response.

The slice does not implement DNSSEC key rollover automation, KSK/ZSK custody, parent DS publication, production signing proof, or browser UAT.

## Verification

- `cd hexdns-console && bun test src/lib/dnssec-workflow.test.ts src/lib/api/client.test.ts src/lib/api/config.test.ts`
- `make fmt-check`
- `git diff --check`
- `make secret-scan`
- `make contract-check-strict`

`cd hexdns-console && bunx tsc --noEmit` remains blocked by the existing missing `vite/client` type dependency in `node_modules`.
