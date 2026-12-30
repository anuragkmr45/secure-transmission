# HexDNS Client-Side / Admin Console Impact

## Current requirement

HexShield can integrate with HexDNS through the Manager API without requiring HexDNS React/Admin Console changes.

However, because HexDNS already has an Admin Console, the following client-side features should be considered before production rollout.

## Minimum production-safe UI expectations

| UI area | Required for MVP? | Recommendation |
|---|---:|---|
| Service account scope creation | Preferred | Add or verify UI can create token with `dns01:*` + `dns01:zone:<zone>` only. |
| Audit event viewer | Preferred | Ensure ACME DNS-01 audit rows show `challenge_fqdn`, actor, result, operation, and redacted value. |
| Integration status page | Nice | Show capabilities endpoint result and production transport warning. |
| Stale cleanup trigger | Nice/admin-only | Show cleanup-stale action only to authorized admin. |
| OpenAPI/docs link | Nice | Link to HexShield adapter contract. |

## UX rule

The UI must not show or log raw ACME TXT challenge values. If displayed for troubleshooting, use a redacted fingerprint or last 4 characters only, but default should be fully redacted.

## Review path

If HexDNS Admin Console support is requested, inspect the HexDNS repository against the expectations in this document and keep the result separate from HexShield runtime-readiness evidence.
