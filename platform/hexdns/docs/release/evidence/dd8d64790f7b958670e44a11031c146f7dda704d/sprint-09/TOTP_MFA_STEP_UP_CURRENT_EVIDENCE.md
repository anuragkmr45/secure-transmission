# TOTP MFA Step-Up Current Evidence

Date: 2026-08-01
Source commit: `c2d147e6743724c2f7ce90ad863d582d78916bc3`
Macro-slice: `HDNS-CODEX-M3`

## Scope

Manager now provides HexDNS-owned TOTP enrollment and runtime step-up for admin human sessions:

- TOTP seeds are generated server-side as unpadded base32 and returned only during enrollment.
- Stored TOTP seed material requires `secrets.Manager` encryption and fails closed with `MFA_SECRET_ENCRYPTION_REQUIRED` when encryption is unavailable.
- Pending TOTP credentials activate only after server-side TOTP verification.
- Successful verification records `auth_sessions.mfa_verified_at`.
- Mutating admin human requests require a fresh MFA verification when MFA is enabled, required for admins, and the user has an active TOTP credential.
- Compliance now reports `enrollment_required` until active TOTP credentials exist, then `configured`; placeholder MFA methods are no longer reported.
- Console checklist/integration copy now describes TOTP step-up instead of placeholder MFA.

## Verification

Passed before the implementation commit:

- `docker run --rm -v /Users/anuragkumar/Desktop/hexdns:/workspace -w /workspace/services/manager-api golang:1.22-alpine sh -lc '/usr/local/go/bin/gofmt -w internal/security/totp.go internal/security/security.go internal/security/security_test.go internal/auth/auth.go internal/store/store.go internal/store/mfa_postgres.go internal/store/postgres.go internal/api/mfa.go internal/api/mfa_test.go internal/api/server.go internal/api/security.go internal/api/security_test.go && /usr/local/go/bin/go test ./internal/security ./internal/store ./internal/api -run "TestTOTP|TestMFAPolicy|TestComplianceSummaryMFA|TestRequireHumanActionAuthentication|TestDefaultIdentityProviders"'`
- `make test-manager`
- `cd hexdns-console && bun test src/lib/compliance-checklist.test.ts`
- `python3 scripts/quality/check_openapi_routes.py`
- `make fmt-check`
- `git diff --check`
- `make secret-scan`

## Material Hashes

- `services/manager-api/internal/api/mfa.go` `2c4940a661b7c4588ac39a26b06332132920699e79b67181e6bca76a585dd0a2`
- `services/manager-api/internal/api/mfa_test.go` `bf6cb26450f14fd948042dac79eecec095bf49c144a10c25508b14013a49220b`
- `services/manager-api/internal/security/totp.go` `abae6f6a7da950e03593fc03556893d6f37c98516ed60a8f2a55243fe7cb9af1`
- `services/manager-api/internal/store/mfa_postgres.go` `0fed01b1cc89707e32eb6bf40390b2120dbb4d4678e00d2377a8bb869d4e7e7f`
- `services/manager-api/migrations/089_totp_mfa_credentials.sql` `6f53cfcba82d7d5b2dfe6b8c1b7ef7732d96eaac6dbd9beaa6a4e515fefc6348`
- `services/manager-api/openapi/openapi.yaml` `6346f9bdd6180b3d777c1c9e4d519b8ab8ca32af62851e3d7274409032e9be08`
- `hexdns-console/src/lib/compliance-checklist.test.ts` `177c36e6dde74cffd1998606f5838ea3ff8cb137eecbababff5cdd8176ac7ee2`
- `hexdns-console/src/routes/_app.security-compliance.tsx` `f01dfb13af38fb036badf3504541cdeaecd42663fd631d9066a24f1749d33024`
- `hexdns-console/src/routes/_app.integrations.tsx` `a2035ddeb238d25087ac3b737e69e990bc42dc163da60fd55a0ebba92cc6cae9`

## Remaining Gates

WebAuthn enrollment, LDAP bind/login, provider role/group mapping, production identity-provider acceptance, clean-target `HDNS-T0398`, external acceptance, UAT, release and GA remain open.
