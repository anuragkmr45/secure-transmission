# Manager client-CA trust reload

Date: 2026-07-19  
Implementation commit: `81d560594e234d760c47e24aba00d6e2084b18f5`

## Implemented boundary

- `clientCAReloader` retains the last parsed `x509.CertPool` in an atomic
  pointer and supplies it to new TLS handshakes through `GetConfigForClient`.
- `SIGHUP` reloads the configured Manager client-CA file independently of the
  Manager server certificate. A malformed, unreadable, or empty PEM replacement
  returns an error and leaves the previously active trust pool unchanged.
- The returned TLS configuration preserves the existing server certificate
  reloader and client-auth mode; no bearer, DNS, database, or migration state is
  changed.

## Evidence

- `services/manager-api/cmd/hexdns-manager/main.go`
- `services/manager-api/cmd/hexdns-manager/tls_certificate_reload.go`
- `services/manager-api/cmd/hexdns-manager/tls_config_test.go`
- `docs/operations/IDENTITY_INTEGRATION.md`

Focused Docker test:

```text
go test ./cmd/hexdns-manager -run 'Test(BuildTLSConfig|ClientCAReloader|ServerCertificate)' -count=1: PASS
go test ./cmd/hexdns-manager -count=1: PASS
```

The test proves a valid CA replacement changes the trust pool and an invalid
replacement retains the prior pool. Production CA issuance, overlap timing,
revocation, trusted-time, multi-replica rollout, and independent UAT remain
separate acceptance gates.

Post-commit frontend aggregate:

- Source `d25efeaa077ca8fe616d540eb56bdf14d69f88eb`; source fingerprint
  `4ab9ba44af005cce3aac368576d7f89336785228d8bee418613c3c3bf8684211`.
- PostgreSQL BFF custody `16/16`; BFF/OIDC/TLS `108/108`; lint `196` files,
  zero errors and 16 warnings; browser/API/mock contracts `144/144`, with zero
  skipped, flaky, or unexpected tests.
- Retained JSON:
  `.hexdns-airgap-work/frontend-quality-evidence/t0395-d25efeaa-41364.json`;
  SHA-256
  `36f17708ffccecd0568c3d5c6e9be12b5c6401a30986302253047d8fa83cfe2b`.
