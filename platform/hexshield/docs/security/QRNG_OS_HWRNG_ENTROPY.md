# QRNG OS-HWRNG Entropy Evidence

HexShield supports only QRNG card method 1 for entropy evidence:

```text
QRNG PCIe or motherboard card
  -> vendor Linux driver
  -> /dev/hwrng
  -> rngd or rng-tools
  -> Linux kernel entropy pool
  -> external crypto or key-generation tool
  -> HexShield config validation and redacted audit evidence
```

HexShield does not consume raw QRNG bytes, does not mix entropy, does not implement a random number generator, and does not generate production private or public keys. Key generation remains owned by external tooling such as OpenSSL, step-ca, cert-manager, an HSM/KMS, VPN tooling, or a device-local keystore.

## Security Boundary

- `/dev/hwrng` data must never be logged, stored, copied into evidence, or placed in config.
- HexShield must never read raw bytes from `/dev/hwrng`.
- HexShield validates only redacted evidence files and safe OS metadata.
- `/dev/hwrng` raw output is not automatically fitness-tested by HexShield.
- Operator, vendor, rngd, and external key-generation evidence is required before making production claims.
- REST QRNG, QRNG API tokens, seed files, and raw entropy inputs are out of scope for this slice.

## Required Operator Evidence

Operators should provide redacted local evidence for:

- `/dev/hwrng` present.
- `/sys/class/misc/hw_random/rng_available`.
- `/sys/class/misc/hw_random/rng_current`.
- rngd or rng-tools service status, or equivalent service-manager evidence.
- vendor driver or module name.
- vendor health-check output with serials, tokens, and support data redacted.
- external key-generation runtime and tool versions.
- operator attestation that production private keys were generated externally.

The default evidence directory is `evidence/entropy`. Suggested files are:

- `hwrng-sysfs.json`
- `rngd-status.txt`
- `vendor-health-redacted.json`
- `keygen-runtime.json`
- `operator-attestation.json`

## What This Can Prove

HexShield can prove at audit time that:

- entropy policy is configured as `os-hwrng`;
- expected evidence files exist;
- evidence output was redacted before reporting;
- configured driver names match captured evidence when available;
- rngd and vendor health evidence is present when required;
- HexShield did not read or log QRNG bytes;
- HexShield did not generate private/public key material.

## What This Cannot Prove Alone

HexShield cannot prove by config alone that:

- a specific private key was generated from QRNG-backed entropy;
- QRNG hardware is physically uncompromised;
- vendor health checks are complete or truthful;
- OpenSSL, step-ca, cert-manager, HSM/KMS, or VPN tooling used the intended entropy source;
- post-quantum TLS was negotiated.

Those claims require external operator evidence and, for TLS negotiation, runtime evidence from the actual endpoint or proxy.

## Config Policy

Only this mode is allowed in this slice:

```yaml
hex_shield:
  entropy:
    mode: os-hwrng
    device: /dev/hwrng
    service: rngd
    require_kernel_entropy_pool: true
    evidence_dir: evidence/entropy
    require_rngd: true
    require_vendor_health: true
    allow_raw_seed_in_config: false
```

Forbidden config fields include `seed`, `randomSeed`, `seedFile`, `rawEntropy`, `raw_entropy`, `entropyBytes`, `entropy_bytes`, `qrngBytes`, `qrng_bytes`, `randomBytes`, `random_bytes`, `privateKey`, `private_key`, `keyMaterial`, and `key_material`.

## Audit Statuses

Entropy inspection and audit use:

- `PASS`: all required evidence is present and policy checks pass.
- `WARN`: non-production optional evidence is missing or incomplete.
- `FAIL`: required evidence is missing or contradicts policy.
- `NOT_VERIFIED`: evidence is absent or insufficient and no production-fail condition applies.

Production and stage profiles require stronger evidence than dev and lab profiles.
