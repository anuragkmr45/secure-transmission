# Console Security Compliance MFA Truth Evidence

Date: 2026-08-01T03:33:36+05:30

Source commit: `88abd4ee7f16a284052f308d07fd1625ab1e05c8`

## Scope

Bounded HDNS-CODEX-M3 console/operator workflow truth-model hardening.

The Security & Compliance identity-provider fixture no longer presents WebAuthn as part of the current HexDNS-owned MFA posture. The visible local-provider and MFA-policy rows now name TOTP MFA and privileged-action step-up only. WebAuthn remains represented only where it is explicitly labeled as an external browser-bound follow-on or as malformed/non-TOTP test input that must be ignored.

The static source validator now covers this route so future edits cannot reintroduce `TOTP/WebAuthn` or `WebAuthn opt-in` as implemented posture text.

## Regression

Focused source validator:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest scripts.quality.tests.test_validators.VersionAndArtifactIdentityTests.test_security_page_bounds_unbacked_actions_and_permissioned_reads -v
```

Result: passed.

Adjacent lightweight console helper subset:

```sh
cd hexdns-console && bun test src/lib/compliance-checklist.test.ts src/lib/mfa-workflow.test.ts src/lib/api/client.test.ts src/lib/api/config.test.ts
```

Result: 37/37 passed.

Diff hygiene:

```sh
git diff --check
```

Result: passed.

## Source Hashes

```text
a6a594f481eec798ac510ad9898b4c11591c4c0eaad9ed88f0f1be6d2f4f3334  hexdns-console/src/routes/_app.security-compliance.tsx
7cd921a89f093013a21fbc79c5ef6610f1126e7d08c587d94f1601379359f295  scripts/quality/tests/test_validators.py
0260c2bf35d99aa23e3eec58064c71e19b4c48e5b818ec35fc9215af8a90e6b1  hexdns-console/src/lib/compliance-checklist.ts
507fd04ebf109c7896bc24904ba4d70728fd0934c239494bc244965260219fa1  hexdns-console/src/lib/mfa-workflow.ts
5a7851a14c649eeb7866cee93f7f2b9ba614c1035522b8c02067ff481b608707  hexdns-console/src/lib/api/client.ts
7c4df0258ef5f55714f62b86bd49c21dad19a52fa7dcdd03fc9ac6a110ec77a1  hexdns-console/src/lib/api/config.ts
```

## Non-Claims

This is bounded console presentation and validator evidence only. It does not implement WebAuthn enrollment, LDAP bind/login, production identity-provider acceptance, clean-target HDNS-T0398, browser UAT, external acceptance, release, production, or GA readiness.
