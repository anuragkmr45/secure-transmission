# End-to-End DNS-01 Test Plan: HexShield + HexDNS + step-ca

## Objective

Prove HexShield can use HexDNS as the DNS authority for private ACME DNS-01 issuance without broad DNS admin access.

## Environment

```text
HexDNS lab or integration environment
step-ca internal ACME server
HexShield CLI
service account token with dns01:* scopes and zone allow-list
internal resolver path only
```

## Test flow

1. Verify HexDNS capabilities endpoint.
2. Verify token has only DNS-01 scopes.
3. Request certificate for `api.signage.prod.infra.local.` from step-ca.
4. Compute challenge owner `_acme-challenge.api.signage.prod.infra.local.`.
5. Call HexDNS present.
6. Call HexDNS check until propagated.
7. Trigger ACME validation.
8. Store issued cert/key to a temporary secure path.
9. Call HexDNS cleanup.
10. Verify cleanup removed only automation-owned TXT value.
11. Verify HexDNS audit includes `challenge_fqdn` and redacted value.
12. Run `hexshield audit` against cert, DNS name, and TLS policy.

## Pass criteria

- Certificate issued successfully.
- Private key permissions safe.
- DNS challenge cleanup completed.
- No raw TXT value appears in logs.
- No bearer token appears in logs.
- No direct PowerDNS/PostgreSQL/zone file access occurs.
- All network access stays inside the air-gapped/internal path.

## Failure cases to test

- Unauthorized zone.
- Invalid challenge FQDN.
- HexDNS propagation timeout.
- step-ca validation failure.
- cleanup conflict with manual TXT value.
- expired/invalid service account token.
- production profile configured with HTTP Manager API URL.
