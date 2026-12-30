# Local verification

The commands below exercise source code, not infrastructure. Use a clean full clone. Do not supply live database URLs, credentials or lab environment variables. Neither the checks nor the integration test needs an actual gateway.

| Command | Scope | Baseline |
| --- | --- | --- |
| `make check` | Cross-component fixtures, gateway/VICI and nftables tests, HexShield against the packaged HexDNS v1 contract | Passed |
| `make pins` | Git ancestry, clean tree, candidate hashes, HexDNS-owned validation | Passed on full checkout |
| `make deps` | Install the two locked npm dependency sets without lifecycle scripts | Passed |
| `make interop` | Routed Go Manager and HexShield builder through VPN polling, runtime, issuance, redemption, policy reconciliation (simulated kernel) and signed ACK verification; retirement projection, denial and recovery fixtures | Passed (synthetic, not live traffic) |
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

For the migration rehearsal only, set `HEXDNS_POSTGRES_INTEGRATION_URL` to a **disposable** PostgreSQL instance with schema creation and pgcrypto support. Run `go -C platform/hexdns/services/manager-api test -count=1 -v ./internal/migrate -run '^TestPostgresIntegrationHistories$'`. Require three passing subtests, not a skip. They create temporary schemas, reconstruct both 095 histories and a fresh installation, check the generation watermark and repeat the migration. This is not a restored site database or upgrade approval.

### Deployment binding (VPN migration 033)

For an external-runtime deployment, a named admin with fresh MFA applies the independently reviewed patch via `PATCH /api/v1/applications/:id`. The approved proposal contains `expected_version` and `approved_deployment_generation`; include the matching `change_request_id` when applying. Publish or update a published/suspended application. A missing binding denies external access. Use an approved explicit `null` to withdraw. Restoring a prior configuration requires a newly approved higher deployment generation, not a cursor rewind. Replacement and withdrawal revoke active sessions and fence outstanding assertions.

Run `npm --prefix platform/vpn/server run test:postgres -- --no-file-parallelism` only with `TEST_DATABASE_URL` pointing to a separate disposable VPN database. Require actual passes, not skips. The session suite checks competing changes, consumed approval, audit, withdrawal and stale redemption.

## Portfolio benchmark

The [technical case study](CASE_STUDY.md) and [standalone simulation](portfolio/index.html) use a [captured run](portfolio/measurements.json) of the [benchmark harness](portfolio/benchmark.mjs). Use a clean checkout with dependencies from `make deps` and Node 24.12.0 with native ML-DSA-65 support. No gateway credentials, privileges, network access or live services are needed for the benchmark itself.

```sh
TSX_DISABLE_CACHE=1 node --import ./platform/vpn/server/node_modules/tsx/dist/loader.mjs docs/portfolio/benchmark.mjs
```

The JSON on stdout reports runtime versions, samples, payload sizes and per-batch p50/p95 in milliseconds. The captured JSON also records the product revision. For an exact source comparison use that revision’s product code with the linked harness. Do not expect identical timings on different runs.

- Compare HTTPS only against HTTPS plus protected DNS at 1, 100 and 300 synthetic addresses. Each row uses 15 warm-ups and 100 timed batches; percentiles use nearest rank. Signing, verification and compilation are timed together, excluding output assertions.
- Check deterministic ordering, two directional permits per permission, absolute expiration on each permit, default drop, and rejection of expired, wrong-gateway and below-minimum-epoch policies. The script never invokes nftables.
- Measure encoded assertion sizes separately with ephemeral Ed25519 and ML-DSA-65 keys. Require rejection of seven changed bindings, either missing signature, legacy format and expiry. Keys, tokens and raw policies are not printed.
- For the interactive page, open the HTML file locally and try all four controls. Only **Approved** should show **Permitted**. The illustration explains decisions; it does not contact any service.

## What this does not prove

No successful fleet deployment, real IKE exchange, PostgreSQL upgrade, Windows installer, live DNS operation, certificate issuance, independent firewall test, throughput result or production security approval is implied. Optional suites that require a configured database are not counted as deployed database tests. The imported component reports and trackers are historical. Use the [roadmap](../ROADMAP.md) for acceptance criteria.

### Admission boundary (P0-05)

Upgrade broker and gateway together. A redeemed active lease is not client-visible admission. The gateway requires the broker's `required_policy` (minimum epoch, app IP/port and protected DNS IP) and strongSwan requires the signed firewall acknowledgement reader. Missing or incompatible fields deny. A matched application TCP and DNS UDP/TCP grant and a current applied ACK are necessary before one-use evidence. The ERP fixture uses the real publisher and signed-content verifier, not a privileged root-owned file or real nftables. Verify file custody, kernel installation and traffic separately on Linux.

```sh
npm --prefix platform/vpn/server test -- test/tunnel-routes.test.ts
node --test platform/vpn/gateway-agent/test/*.test.mjs
node --test platform/vpn/firewall-reconciler/test/{apply-acknowledgement,reconciler,signed-snapshot,nft-compiler}.test.mjs
```

### Key-safe diagnostics (P0-08)

Run `node --test platform/vpn/scripts/tests/{collect-linux-target-packet-path-evidence,run-target-packet-path-acceptance-guard,assemble-target-packet-path-evidence-bundle,verify-target-packet-path-evidence-bundle}.test.mjs` and `sh -n platform/vpn/deploy/local-strongswan/integration-client.sh`. No live targets. The collector uses only [state counts](https://github.com/iproute2/iproute2/blob/main/ip/xfrm_state.c) and [policy counts](https://github.com/iproute2/iproute2/blob/main/ip/xfrm_policy.c); never fall back to listing SAs. Hostname and kernel are hashed. Counters are aggregate readiness hints, not proof of a particular tunnel. Unsupported count output blocks evidence collection. Rehearse with the approved Linux image before relying on these reports.
