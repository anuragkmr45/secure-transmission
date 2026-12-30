# Source baseline

This is a single Git repository with normal directories: no submodules, subtree remotes or dependencies on private Git history. Future integrated changes belong here. Original checkouts and their branches were left in place. Upstream history and historical QA records were not replayed as new results.

| Destination | Selected source tip | Import decision |
| --- | --- | --- |
| `platform/vpn` | `secureTransmission` main `a24ea9a03ab779bd3a51bb777ab0b0e2ab55f0eb` | Committed product source. No private commit graph, untracked builds or local runtime configuration. |
| `platform/hexshield` | `HexShield` main `7edf749930c67bd2e1f69a73f052de616092c02a` | Includes the two committed documentation updates after `f5ccf3f`. Uncommitted workspace edits and unrelated experimental branches were not published. |
| `platform/hexdns` | `hexdns` main `99366d4e5c7416c02b6e87091acdc1cf518e058c` + deployment-plan `23f24bf210fd2d3a6998402e4eff47853da316c4` | Combined resolver invalidation, snapshot signing, removal API, console token templates and secure-cookie settings. |

## Intentional differences

- The HexDNS branch merge retained both sets of Manager configuration, startup wiring and server fields, and the console HTTPS cookie example. The stray browser capture is excluded.
- **Migration collision:** upstream branches each had a different 095. Here `095_resolver_cache_invalidations.sql` retains main's identity and `096_secure_transmission_coherent_projection.sql` follows. The runner stores complete filename stems. An installation using the earlier projection 095 would see 096 as a new migration. Do not run an in-place upgrade until a disposable PostgreSQL restore has verified both starting histories, data preservation and an idempotent second run. No live migration was performed.
- The bounded publication candidate originally named `675d90bd44f16c106faac2f15693cf8f5c0e46ed` in HexDNS history. The local candidate manifest and independent HexShield pin now name import commit [743109e78b](https://github.com/anuragkmr45/secure-transmission/commit/743109e78bb5789b21aae90dc9081108d158f91b). The packaged v1 files and their hashes were not rewritten. Manager OpenAPI also includes resolver endpoints. This pin is a reproducible local integration baseline, **not** an external release or approval. Future package changes need a reviewed new candidate, not a disabled check.
- VPN workstation paths, specific LAN examples and an example encryption value were replaced with public-safe examples or placeholders. The Linux client certificate test can use Homebrew OpenSSL 3 on macOS. The Gradle wrapper is retained; the generated Windows collector executable is not. Build it separately with [the Windows packaging script](../platform/vpn/scripts/windows/build-windows-computer-collector.ps1) before testing its download or packaging a web release.
- The [campus diagram](architecture/secure-transmission-architecture.html) and PNG are design assets. They do not constitute live verification.

## Maintenance policy

Run component commands from their respective directories. Keep independent lockfiles, migration sequences, database ownership and process identities. No runtime component may import another component's internals. Repository-level tests may import both sides of a boundary. Older references to sibling repositories, historic SHAs and tracker statuses describe the original environment. The [root verification record](VERIFICATION.md) is the baseline for this tree.

Do not bulk-copy a later checkout over the monorepo. Compare it with the selected source tip, review only the delta, and rerun affected tests. A rollback of future work should revert the relevant change in this repository while retaining the import ancestor. Reverting code does not roll back a database, DNS change or issued credential.
