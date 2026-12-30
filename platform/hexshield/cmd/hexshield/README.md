# hexshield CLI Entrypoint

The CLI is the administrative and diagnostic interface to the
[HexShield platform](../../README.md). Run it from the repository root with
Node.js 20 or newer and installed dependencies.

```sh
node cmd/hexshield/hexshield.js --help
node cmd/hexshield/hexshield.js validate --config examples/config/hexshield.prod-mtls.yaml
```

In the command list below, `hexshield` stands for `node cmd/hexshield/hexshield.js`.
Use the [dashboard or REST API](../../docs/api/README.md) to register applications
and track deployed state. Local render and validation output is diagnostic.
See [SDK status](../../sdk/README.md) for application integration options.

Implemented command groups:

- `hexshield --help`
- `hexshield version`
- `hexshield validate --config <path>`
- `hexshield render envoy --config <path>`
- `hexshield render nginx --config <path>`
- `hexshield render haproxy --config <path>`
- `hexshield render stunnel --config <path> --local-bind <127.0.0.1:port>`
- `hexshield render kubernetes --config <path> --fqdn <fqdn> --dns-zone <zone>`
- `hexshield native postgres --config <path> --host <host> --database <name>`
- `hexshield native valkey --config <path> --host <host>`
- `hexshield native minio --config <path> --host <host>`
- `hexshield native nats --config <path> --host <host>`
- `hexshield native mqtt --config <path> --host <host>`
- `hexshield package create --bundle-dir <path>`
- `hexshield package verify --bundle-dir <path>`
- `hexshield package verify-signed --bundle-dir <path> --public-key <path>`
- `hexshield package metrics --bundle-dir <path>`
- `hexshield audit --config <path>`
- `hexshield audit --config <path> --generated-file <path>`
- `hexshield audit --config <path> --runtime-url <url>`
- `hexshield audit --config <path> --bundle-dir <path>`
- `hexshield audit --config <path> --entropy-evidence-dir <path>`
- `hexshield audit --config <path> --pq-runtime-evidence-file <path> --pq-negotiated-group-evidence-file <path>`
- `hexshield entropy inspect --config <path> --evidence-dir <path>`
- `hexshield device enroll --config <path> --device-id <id> --fleet <fleet> --site <site> --dns-zone <zone>`
- `hexshield device revoke --device-id <id> --fleet <fleet> --site <site> --dns-zone <zone> --reason <reason>`
- `hexshield device check --device-id <id> --fleet <fleet> --site <site> --dns-zone <zone> --denylist-file <path>`
- `hexshield dns capabilities --provider hexdns --config <path>`
- `hexshield dns present --provider hexdns --config <path> --value-file <path>`
- `hexshield dns check --provider hexdns --config <path> --value-file <path>`
- `hexshield dns cleanup --provider hexdns --config <path> --value-file <path>`
- `hexshield dns cleanup-stale --provider hexdns --config <path>`
- `hexshield cert dry-run --config <path> --zone <zone> --fqdn <fqdn>`
- `hexshield cert inspect --cert-file <path> --key-file <path> --trust-bundle <path> --identity <id>`
- `hexshield cert --help`
- `hexshield audit --help`

S7 DNS commands use the HexDNS Manager API adapter only. Raw DNS-01 TXT values must be provided with `--value-file` and must not be printed.

S8 validation checks step-ca private ACME config in `hexshield validate`.

S9 `cert dry-run` uses step-ca config validation and an in-memory DNS provider to simulate order, challenge, DNS present/check, validation, and cleanup. It does not contact step-ca, contact HexDNS, issue certificates, or write certificate/private-key material.

S10 `cert inspect` checks local certificate material, owner-only private-key permissions, trust bundle state, expiry health, renewal metadata, and targeted denylist status. It does not read or print private-key material.

S11 `render` generates deterministic Envoy, NGINX, HAProxy, and stunnel proxy config foundations from validated HexShield policy. mTLS profiles require client certificate validation, and stunnel legacy plaintext binds must be loopback-only.

S12 `native` generates deterministic PostgreSQL, Valkey, MinIO/S3, NATS, and MQTT native TLS helper settings from validated HexShield policy. It does not connect to those services or include raw credentials.

S13 `render kubernetes` generates a cert-manager/HexDNS DNS01 webhook design bundle with Secret references, cert-manager resources, trust-manager bundle distribution, and restrictive NetworkPolicy examples. It does not implement or run a live webhook.

S14 `package` creates and verifies a local offline bundle with SHA-256 checksums, a minimal SBOM, docs, tests, tracker evidence, exact bundle membership checks, symlink rejection, signed release-attestation verification with a supplied public key, and safe Prometheus text metrics. It reads and writes local files only.

S15 `audit` emits redacted JSON evidence for config policy, generated files, runtime target policy, CI gates, and supply-chain/offline bundle checks. Live runtime probing is disabled by default and restricted to loopback unless explicitly allowed.

S16 `device` creates offline device identity/enrollment plans, targeted denylist records, and local denylist checks. It does not generate private keys, issue certificates, contact step-ca, contact HexDNS, call PowerDNS, write HexDNS PostgreSQL, or write zone files.

S17A adds `scripts/ga-readiness-check.js` and `evidence/ga-readiness/ga-readiness.template.json` for validating GA gate evidence structure. It does not close GA or claim QA_FULL.

S18A `entropy inspect` performs read-only QRNG card method 1 evidence checks for `/dev/hwrng`, Linux `hw_random` sysfs metadata, rngd/rng-tools evidence, vendor health evidence, and external key-generation evidence. It never reads raw `/dev/hwrng` bytes, runs vendor commands, accepts raw seeds, or generates private/public keys.

S18B `pq_tls` policy supports `audit-only`, `prefer-hybrid`, and `require-hybrid` modes for OpenSSL-style PQC capability evidence. It reports ML-KEM, ML-DSA, SLH-DSA, and hybrid group capability from safe local/fixture evidence, but it does not implement PQC algorithms and does not claim actual negotiated TLS groups without explicit evidence.

Live certificate issuance, proxy reloads, container syntax validation, SDK wrappers, live native connectivity, live Kubernetes webhook behavior, production release-signing authority approval, container image mirroring, live offline install QA, live QRNG hardware QA, live PQC negotiated-group QA, live device enrollment QA, live HexDNS plus step-ca E2E evidence, and broader production audit QA belong to later slices.
