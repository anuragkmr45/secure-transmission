# Device Onboarding and Revocation Runbook

S16 defines the HexShield device onboarding model for on-prem and
air-gapped operators. It creates offline plans and targeted denylist records; it
does not issue certificates or generate private keys.

## Identity Convention

For a device such as `player-001` in fleet `lobby` at site `hq`, using DNS zone
`prod.infra.local`, HexShield plans:

- x509 subject: `CN=device:hq:lobby:player-001`
- DNS SAN: `player-001.lobby.devices.prod.infra.local`
- URI SAN: `spiffe://hexshield.local/device/hq/lobby/player-001`
- authorization subject: `device:hq:lobby:player-001`

The device ID, fleet, site, DNS zone, and trust domain must be DNS-label safe so
certificate identity and DNS/SAN validation stay deterministic.

## Plan Enrollment

```bash
node cmd/hexshield/hexshield.js device enroll \
  --config examples/config/hexshield.prod-mtls.yaml \
  --device-id player-001 \
  --fleet lobby \
  --site hq \
  --dns-zone prod.infra.local \
  --json
```

The enrollment plan records:

- device identity and SANs
- required unique per-device private material
- expected CSR, certificate, chain, and trust bundle file names
- a safe DNS-01 dry-run command for the planned DNS SAN
- security flags proving no live CA or DNS mutation occurred

Operators must generate the unique private key on the device or an approved HSM.
HexShield S16 never reads, writes, prints, or stores private key material.

## Revoke One Device

```bash
node cmd/hexshield/hexshield.js device revoke \
  --device-id player-001 \
  --fleet lobby \
  --site hq \
  --dns-zone prod.infra.local \
  --reason incident-response \
  --denylist-file /tmp/hexshield-device-denylist.json \
  --json
```

The denylist record blocks only the matching device identity. It does not require
rotating every fleet or site certificate.

## Check Access

```bash
node cmd/hexshield/hexshield.js device check \
  --device-id player-001 \
  --fleet lobby \
  --site hq \
  --dns-zone prod.infra.local \
  --denylist-file /tmp/hexshield-device-denylist.json \
  --json
```

Exit code `0` means the device is allowed by the local denylist check. Exit code
`1` means the device is blocked.

## Security Boundaries

- No raw secrets, tokens, passwords, private keys, or ACME TXT challenge values
  may be logged.
- S16 does not call step-ca, HexDNS, PowerDNS, HexDNS PostgreSQL, or zone
  files.
- Production HexDNS integration remains Manager API-only in later slices.
- Private key material must be generated on-device or in an approved HSM.
- Revocation records are targeted to one device and do not imply broad rotation.
- `QA_FULL` requires later live enrollment and incident-response evidence.
