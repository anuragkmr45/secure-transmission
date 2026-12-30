# Console MFA Hardening Checklist Truth Evidence

Date: 2026-07-31T22:15:16+05:30

Source state: same macro-slice commit as this evidence document.

## Scope

The console security hardening checklist now treats Manager MFA readiness as warning unless the Manager reports a configured runtime MFA status and administrator MFA is required.

Before this change, the `/security` hardening tab marked `MFA required for administrators` as ready whenever `requiredForAdmins=true`. That could overstate the Manager truth model added by the M3 MFA readiness work, where enabled HexDNS-owned placeholder MFA reports `status=readiness_placeholder` while TOTP/WebAuthn enrollment remains unimplemented.

The checklist status decision now lives in `hexdns-console/src/lib/compliance-checklist.ts`, and the security route uses that helper instead of deriving readiness from the boolean alone.

## Regression

Focused frontend unit regression:

```sh
cd hexdns-console && bun test src/lib/compliance-checklist.test.ts
```

Result: 2/2 passed. The test proves `readiness_placeholder` remains warning even when `requiredForAdmins=true`, and that `configured` only passes when administrator MFA is also required.

Adjacent frontend unit/SSR/API-client subset:

```sh
cd hexdns-console && bun test src/lib/error-page.test.ts src/lib/api/client.test.ts src/lib/api/config.test.ts src/lib/compliance-checklist.test.ts
```

Result: 30/30 passed.

Browser contract attempt:

```sh
cd hexdns-console && bunx playwright test --project=api e2e/specs/compliance-evidence-truth.spec.ts
```

Result: not executed to browser. `bunx playwright` used a temporary Playwright package and failed to resolve the project `@playwright/test` dependency because `hexdns-console/node_modules` was absent.

Dependency-install fallback:

```sh
cd hexdns-console && bun install --frozen-lockfile
```

Result: failed with HTTP 403 responses from the configured package mirror. No committed lockfile/source changes were made. The generated ignored `hexdns-console/node_modules` directory was removed after the failed install.

Docker frontend-quality fallback:

```sh
docker image inspect hexdns/frontend-quality:latest
```

Result: failed because no approved local `hexdns/frontend-quality:latest` image was present on this daemon.

## Source Hashes

```text
0260c2bf35d99aa23e3eec58064c71e19b4c48e5b818ec35fc9215af8a90e6b1  hexdns-console/src/lib/compliance-checklist.ts
54ece800363d0f50500e3480624055a228725b458c4bba292ac98888da5e7d5d  hexdns-console/src/lib/compliance-checklist.test.ts
210994d34f9c1763c466c9f3274fe2880085880a9c54290e6dcad2d4f151ec44  hexdns-console/src/routes/_app.security.tsx
```

## Non-Claims

This is bounded HDNS-CODEX-M3 console presentation truth-model hardening only. It does not implement HexDNS-owned TOTP/WebAuthn enrollment, runtime step-up authentication, production identity-provider acceptance, clean-target HDNS-T0398, browser UAT, external acceptance, release, production, or GA readiness.
