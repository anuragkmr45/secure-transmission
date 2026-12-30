# DNS-01 Dry-Run Certificate Flow

S9 adds a dry-run orchestration path for the future step-ca private ACME DNS-01 certificate flow.

This slice validates the control flow only:

```text
ACME order shape
  -> DNS-01 challenge shape
  -> DNS present through a HexShield DNS provider
  -> DNS check
  -> ACME validate shape
  -> best-effort DNS cleanup
```

S9 does not contact live step-ca, does not create a real ACME order, does not issue certificates, does not write certificate or private-key material, and does not call HexDNS directly. The CLI smoke command uses an in-memory DNS provider for offline/operator verification.

## Operator Smoke

Run the dry-run flow:

```sh
node cmd/hexshield/hexshield.js cert dry-run \
  --config examples/config/hexshield.prod-mtls.yaml \
  --zone prod.infra.local \
  --fqdn signage-api.prod.infra.local \
  --json
```

Expected posture:

- `certificateIssued` is `false`.
- `issuanceAttempted` is `false`.
- `liveAcmeRequest` is `false`.
- DNS cleanup is attempted after the challenge check.
- Output includes `challengeFqdn` for operations evidence.
- Output must not include DNS-01 TXT material, ACME challenge tokens, Authorization headers, service account tokens, passwords, or private keys.

## Security Rules

- Raw DNS-01 TXT material is generated internally for dry-run and is never printed.
- User-supplied raw challenge material flags are rejected.
- Cleanup runs best-effort after DNS presentation, including failure paths.
- Production HexDNS integration remains Manager API-only.
- No PowerDNS calls, HexDNS PostgreSQL calls, or zone-file writes are allowed.
- This dry-run evidence is development verification only; live step-ca plus HexDNS E2E remains QA/e2e evidence.

## API Surface

S9 exposes:

- `internal/ca/stepca/dry-run.js`
- `internal/app/cert-cli.js`

The main dry-run API is:

```js
runStepCaDns01DryRun({
  hexShieldConfig,
  dnsProvider,
  fqdn,
  zone,
});
```

The `dnsProvider` must satisfy the HexShield DNS provider contract. S9 tests use `createMockDnsProvider()` to prove the flow without live DNS or live CA dependencies.
