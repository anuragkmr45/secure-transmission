# MFA External Method Boundary Evidence

Source commit: `f17f1ce8a0f2b438efd88dd9cecf542ee6f7105d`

HexDNS Manager MFA enrollment remains HexDNS-owned TOTP only. The compliance summary now exposes `supportedMethods=["totp"]` and `externalMethods=["webauthn"]` with an upstream OIDC/passkey note, so WebAuthn is machine-readable as an external identity-provider assurance boundary rather than an unfinished Manager enrollment method. The Console Security, Security & Compliance, and Integrations views render the same boundary.

Focused verification before evidence sync:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/security -run TestMFAPolicyStatusReportsTOTPEnrollmentState -count=1`
- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine go test ./internal/api -run 'Test(ComplianceSummaryMFAEnabledReportsEnrollmentRequiredWithoutCredentials|TOTPEnrollmentActivationAndRuntimeStepUp)' -count=1`
- `bun test src/lib/compliance-checklist.test.ts src/lib/mfa-workflow.test.ts src/lib/api/client.test.ts src/lib/api/config.test.ts`
- `make fmt-check`
- `git diff --check`
- `make secret-scan`

Post-sync validation repinned `evidence/integration/HEXDNS_HEXSHIELD_INTEGRATION_CANDIDATE.json` to the source commit because Manager OpenAPI is HexShield candidate material. The post-sync gates passed: active-index validation, `make docs-check`, `make tracker-check`, `make fmt-check`, `git diff --check`, `make contract-check-strict`, and `make secret-scan`.

Remaining gates are external: production identity-provider acceptance, upstream WebAuthn/passkey IdP acceptance, live browser UAT, clean-target frontend qualification, release acceptance, and GA.
