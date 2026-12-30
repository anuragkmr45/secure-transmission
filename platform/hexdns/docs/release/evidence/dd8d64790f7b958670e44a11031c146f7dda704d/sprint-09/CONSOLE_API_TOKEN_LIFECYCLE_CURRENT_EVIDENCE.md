# Console API Token Lifecycle Evidence

Source commit: `61bbe01ab1fa7431375c303d24f798218244a35f`

## Scope

This HDNS-CODEX-M3 slice wires the Console Security API-token table to the existing Manager token rotation and revocation contracts. Human users with `security:write` can rotate a token and receive the new raw value once, or revoke a token after confirmation. API-token principals and read-only users do not receive lifecycle controls. Revoked rows are rendered without active lifecycle actions.

The slice does not change Manager token policy, token hashing, human-action authentication, or production identity-provider acceptance.

## Verification

- `cd hexdns-console && bun test src/lib/api-token-workflow.test.ts src/lib/api/client.test.ts src/lib/api/config.test.ts`
- `make fmt-check`
- `git diff --check`
- `make secret-scan`
- `make contract-check-strict`

Blocked local frontend gates:

- `cd hexdns-console && bunx tsc --noEmit` fails before source checking because `vite/client` type definitions are missing from local `node_modules`.
- `cd hexdns-console && bunx playwright test e2e/specs/integrations-token-api-truth.spec.ts` fails before running tests because local `@playwright/test` is missing.
