# Runtime Secret Exposure Remediation

Machine-readable companion: `trackers/runtime-secret-exposure-remediation.json`.

Status: **BLOCKS_PRODUCTION**.

## Summary

- HEAD no longer contains `demo-recommission-20260809-145231/runtime`.
- Current-tree content scan in `AUDIT-PASS-008` did not find private key, raw runtime secret, password, token, HMAC, PFX/PKCS12, or QRNG seed markers.
- Git history still contains 26 runtime artifacts from `demo-recommission-20260809-145231/runtime`.
- The material was introduced by `d7153b6966d19c40c7a80be30a1233499c4b2475` on `2026-08-09`.
- The material was removed by `f23c6b739d58b9b4eae36b3bd66af821b9d2b93c` on `2026-08-30`.
- Production remains blocked until rotation and destructive history purge are completed and verified.

## Rotate

- Reset demo administrator MFA enrollment and invalidate active sessions.
- Revoke and reissue gateway service tokens.
- Rotate bootstrap HMAC material and invalidate pending bootstrap/redemption artifacts.
- Rotate field encryption material; re-encrypt retained non-demo data or destroy contaminated demo stores.
- Rotate affected PostgreSQL role passwords.
- Rotate session signing/sealing material and invalidate sessions signed under the exposed value.
- Reissue TLS, tunnel, gateway-agent, gateway, application, and CA lineages; remove old trust anchors.
- Retire contaminated runtime trust key IDs and publish fresh public verifier material after a new ceremony.

## Purge

Do not run a history rewrite casually. Required purge scope includes `main`, `origin/main`, `origin/check-01`, all tags, release archives, CI/cache/artifact mirrors, developer clones, and backup bundles.

Minimum validation after purge:

```powershell
git log --all --name-only --pretty=format: | Sort-Object -Unique | rg "(?i)(demo-recommission-.*/runtime|runtime/(secrets?|tls)|privkey\.pem|session_secret|postgres_password|field_encryption_key|device-certificate-bootstrap-hmac|gateway-agent-token|mfa-qr|\.pfx|\.p12|\.pkcs12)"
git rev-list --all --objects | rg "demo-recommission-20260809-145231/runtime/"
node scripts\assurance\run-production-repository-preflight-guard.mjs
```

Closure requires those history scans to return no exposed runtime paths, repository preflight to pass, and non-secret rotation evidence to be retained in the approved immutable evidence store.
