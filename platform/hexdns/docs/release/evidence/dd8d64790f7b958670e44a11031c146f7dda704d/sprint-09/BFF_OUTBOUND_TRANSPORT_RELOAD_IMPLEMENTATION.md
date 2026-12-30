# BFF outbound Manager transport reload

Date: 2026-07-19  
Scope: bounded B0013/B0008 transport lifecycle improvement

## Implemented behavior

- `createManagerTransport` loads the Manager CA, client certificate, and client
  key as one bundle.
- The CA and client certificate are bounded regular non-symlink files. The
  client key retains owner-only custody and pair/validity/clientAuth checks.
- A `reload` operation validates the complete replacement, including TLS
  context parsing, before swapping it for future Manager requests.
- A malformed, mismatched, expired, or otherwise unreadable replacement leaves
  the previously valid bundle active.
- The on-prem console process invokes the transport reload together with its
  inbound server-pair reload on `SIGHUP`.

Evidence:

- `hexdns-console/server/bff-session.mjs`
- `deploy/onprem/images/console-server.mjs`
- `hexdns-console/server/bff-session.test.mjs`

## Boundaries

This is a source-tested reload boundary, not a certificate authority. SecureCommKit,
HexShield, or the approved site trust plane still issues, installs, renews, and
revokes application/workload certificates. The Manager client-CA trust pool now
has its own validated `SIGHUP` reload boundary, so a staged overlap bundle can be
accepted without a process restart; CA overlap timing, retirement, and rolling
multi-replica acceptance remain operator and production gates. Complete-chain/
revocation policy, trusted time, production key custody, and independent UAT remain
open.
