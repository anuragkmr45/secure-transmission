# Manager PowerDNS outbound TLS reload

Date: 2026-07-19  
Implementation commit: `9d0e2c6`

## Implemented boundary

- `PowerDNSProvider` retains its outbound `http.Client` behind an atomic
  pointer. HTTPS client construction still validates the configured CA,
  optional client certificate/key pair, and server name as one bundle.
- Manager `SIGHUP` now rebuilds and swaps the PowerDNS HTTPS client only after
  the replacement files parse successfully. A malformed or unreadable
  replacement leaves the previous client active.
- HTTP PowerDNS providers remain unchanged; there is no TLS material to reload.
- SecureCommKit/HexShield/site PKI remains responsible for issuance,
  revocation, overlap, and custody. HexDNS only activates staged artifacts.

## Evidence

- `services/manager-api/internal/dns/powerdns.go`
- `services/manager-api/internal/dns/powerdns_test.go`
- `services/manager-api/cmd/hexdns-manager/main.go`

Focused and complete Manager tests:

```text
go test ./internal/dns ./cmd/hexdns-manager -count=1: PASS
make test-manager: PASS
```

The focused test proves valid replacement swaps the outbound client and an
invalid CA replacement retains the last valid client.

Post-change frontend aggregate:

- Source `9d0e2c6db37b7b6500d6c6a01c1f50556c04b3d1` (implementation commit
  `9d0e2c6`); source fingerprint
  `b969d788429b1c78e63d62a55191bb58238095cede8f9de7284f799a4a1ac6e5`.
- PostgreSQL BFF custody `16/16`; BFF/OIDC/TLS `108/108`; lint `196` files,
  zero errors and 16 warnings; browser/API/mock contracts `144/144`, with zero
  skipped, flaky, or unexpected tests.
- Retained JSON:
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-9d0e2c6d-47622.json`;
  SHA-256
  `2d63160a1c3bc5a5bcb9a654a2ef10f9a5647bcf25a65c39259dd1bc4ee3617d`.

This remains same-daemon ARM64 evidence. Clean-target T0398, independent
egress attestation, production PKI lifecycle, multi-replica acceptance, and
independent UAT remain open.
