# Device Onboarding Internals

S16 adds the local device onboarding model used by `hexshield device`.

Implemented scope:

- per-device identity normalization
- x509 common-name and DNS/URI SAN planning
- authorization claim mapping
- offline enrollment plan creation
- targeted device denylist records
- denylist access checks for one device

Out of scope for S16:

- private key generation
- certificate issuance
- live step-ca calls
- live HexDNS calls
- PowerDNS calls
- HexDNS PostgreSQL access
- zone-file writes
- device agent installation

The model treats each device as a separately revocable identity:

```text
CN=device:<site>:<fleet>:<device-id>
DNS SAN=<device-id>.<fleet>.devices.<dns-zone>
URI SAN=spiffe://<trust-domain>/device/<site>/<fleet>/<device-id>
```

Revocation records are targeted to a single device identity and set
`broadRotationRequired` to `false`. Fleet-wide or site-wide revocation must be
a separate incident-response decision, not a side effect of S16.
