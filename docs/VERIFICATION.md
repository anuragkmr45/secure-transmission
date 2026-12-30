# Local verification

The commands below exercise source code, not infrastructure. Use a clean full clone. Do not supply live database URLs, credentials or lab environment variables. Neither the checks nor the integration test needs an actual gateway.

| Command | Scope | Baseline |
| --- | --- | --- |
| `make check` | Three cross-component fixture checks, 66 gateway/VICI and nftables tests, HexShield against the packaged HexDNS v1 contract | Passed |
| `make pins` | Git ancestry, clean tree, candidate hashes, HexDNS-owned validation | Passed on full checkout |
| `make deps` | Install the two locked npm dependency sets without lifecycle scripts | Passed |
| `make interop` | Real HexShield retirement projection through the VPN validator and verifier; transient signing identity and synthetic rows | Passed |
| `make vpn` | Server typecheck, 68 tests in six suites, Linux platform and web resource checks | Passed |
| `make shield` | Deployment, signed snapshot, DNS removal, path restrictions and credential UI/API tests | Passed |
| `make dns` | Manager API, config, store, migration sequence and startup tests; agent DNS probe and resolver cache | Passed with a short, physical temporary path |
| `make dns-console` | Seven scope-template and token-workflow tests | Passed |
| `make writer-linux` | Full agent writer package, including Unix socket and filesystem boundary cases | **Open:** failed on macOS; rerun on Linux |

Test environment: Node 24, npm, Bun 1.3, Python 3, OpenSSL 3, Go 1.26.12 and Make. The Go modules declare 1.22. First-time dependency installation needs package registry access. No global Go installation is required if `GO` is set to an absolute Go executable for Make.

```sh
make check
make pins
make deps
make interop vpn shield
make dns-console
make dns
```

On macOS a long system temporary path can fail signer and PKI directory checks. To reproduce the Manager run, use a short private directory under the physical path, not a symlink:

```sh
lab_tmp=$(mktemp -d /private/tmp/st.XXXXXX) && TMPDIR="$lab_tmp" make dns
```

The Manager tests can leave synthetic acceptance reports under the private directory's `hexdns-acceptance/` subdirectory. Review those locally and move only that temporary directory to Trash when finished. Do not commit reports.

On Linux use a private short temporary directory and run `make writer-linux`. The macOS failures included socket path bounds and the filesystem rejecting an invalid UTF-8 fixture. Do not loosen the writer's validation to make a host-dependent test pass.

## What this does not prove

No successful fleet deployment, real IKE exchange, PostgreSQL upgrade, Windows installer, live DNS operation, certificate issuance, independent firewall test, throughput result or production security approval is implied. Optional suites that require a configured database are not counted as deployed database tests. The imported component reports and trackers are historical. Use the [roadmap](../ROADMAP.md) for acceptance criteria.
