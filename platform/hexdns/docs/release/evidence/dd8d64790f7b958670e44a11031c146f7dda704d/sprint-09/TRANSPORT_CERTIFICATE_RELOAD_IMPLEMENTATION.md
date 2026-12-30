# Transport certificate reload — bounded implementation

Date: 2026-07-19  
Scope: Manager server certificate, Manager client-CA trust, browser-facing console/BFF server certificate, BFF outbound Manager bundle, and PowerDNS outbound HTTPS bundle

## Ownership

SecureCommKit/HexShield or the approved site PKI still issues, installs, renews, revokes, and retires application/workload and transport certificates. HexDNS does not turn a DNS-01 TXT record into a certificate and does not store or rotate the workload private key.

## Implemented behavior

- `services/manager-api/cmd/hexdns-manager/tls_certificate_reload.go` loads and validates the configured server certificate/key pair before serving, stores only the last validated pair, and exposes it through a TLS `GetCertificate` callback.
- Manager handles `SIGHUP` as a reload request. A valid replacement becomes active for new handshakes; a malformed, missing, or mismatched replacement is rejected and the prior pair remains active. `SIGTERM`/`SIGINT` still perform graceful shutdown.
- The same Manager reload boundary independently refreshes the configured client-CA trust pool. A valid replacement is supplied to new client handshakes; malformed or unreadable PEM retains the prior pool.
- `hexdns-console/server/tls-reload.mjs` bounds regular non-symlink certificate/key files, requires the private key to be owner-only, and calls `setSecureContext` only after a complete pair is readable. The console handles repeated `SIGHUP` requests and retains the current context when a replacement fails.
- The BFF outbound Manager CA/client certificate/key bundle is validated as one replacement and swapped on `SIGHUP`; malformed or incomplete material retains the previous valid bundle. Manager's outbound PowerDNS HTTPS bundle follows the same fail-closed reload rule. Atomic staging, overlap, and rolling acceptance remain operator responsibilities.

## Verification

Evidence:
- `services/manager-api/cmd/hexdns-manager/tls_certificate_reload_test.go`: valid replacement swaps, invalid replacement retains the last valid certificate
- `services/manager-api/cmd/hexdns-manager/tls_config_test.go`: valid client-CA replacement swaps, invalid replacement retains the prior trust pool
- `hexdns-console/server/tls-reload.test.mjs`: bounded custody, final-symlink rejection, and context replacement tests pass `3/3`
- `hexdns-console/server/bff-session.test.mjs`: valid and invalid BFF outbound bundle reload behavior
- `services/manager-api/internal/dns/powerdns_test.go`: valid and invalid outbound PowerDNS TLS bundle reload behavior
- `make test-manager`: Manager command and all Manager packages pass
- `make frontend-quality-all`: current source BFF/OIDC and browser/API/mock aggregate pass; retained run `t0395-bdbcd3ca-6408`

## Boundary

This is source/unit and current Docker aggregate evidence, not production CA rollover, issuance, revocation, trusted-time, multi-replica, restart/rollback, or independent UAT evidence. Do not mark application/workload certificate rotation as implemented in HexDNS.
